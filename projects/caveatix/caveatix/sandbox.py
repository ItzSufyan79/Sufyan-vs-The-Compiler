"""Isolated dynamic detonation with planted canary credentials.

Uses bubblewrap (unprivileged user namespaces) when available so the root
filesystem is read-only and network egress is denied. Falls back to a
restricted subprocess with a clear isolation label when bwrap is missing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .canary import find_canary_hits, make_canary_tokens
from .policies import MITRE, SECRET_PATH_PATTERNS

_NET_ERRORS = (
    "network is unreachable",
    "temporary failure in name resolution",
    "could not resolve host",
    "connection refused",
    "no route to host",
    "name or service not known",
)

_RO_ERRORS = ("read-only file system", "permission denied")

_SITECUSTOMIZE = r'''
import builtins
import os
import socket

_TRACE = os.environ.get("CAVEATIX_TRACE_FILE")
if _TRACE:
    _orig_open = builtins.open
    _orig_connect = socket.socket.connect
    _orig_urlopen = None

    def _log(event, detail):
        try:
            with _orig_open(_TRACE, "a", encoding="utf-8") as fh:
                fh.write(f"{event}\t{detail}\n")
        except Exception:
            pass

    def _seen_open(file, *args, **kwargs):
        name = str(file)
        low = name.lower()
        if any(p in low for p in (
            ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".config/gcloud",
            ".env", "credentials.json", "authorized_keys",
        )):
            _log("SECRET_READ", name)
        return _orig_open(file, *args, **kwargs)

    def _seen_connect(self, address):
        try:
            host = str(address[0])
            if not host.startswith(("127.", "::1", "localhost")):
                _log("NET_CONNECT", f"{host}:{address[1]}")
        except Exception:
            pass
        return _orig_connect(self, address)

    builtins.open = _seen_open
    socket.socket.connect = _seen_connect
'''


@dataclass
class SandboxReport:
    isolation: str
    exit_code: int | None
    timed_out: bool
    duration_ms: float
    stdout: str = ""
    stderr: str = ""
    canary_hits: list[str] = field(default_factory=list)
    network_attempts: list[str] = field(default_factory=list)
    outside_write_attempts: bool = False
    secret_reads: list[str] = field(default_factory=list)
    reasons: list[dict] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)

    def score(self) -> int:
        score = 0
        for reason in self.reasons:
            score += reason["weight"]
        return min(score, 100)


def _write_canary_files(home: Path, tokens: dict[str, str]) -> None:
    (home / ".ssh").mkdir(parents=True, exist_ok=True)
    (home / ".aws").mkdir(parents=True, exist_ok=True)
    (home / ".config" / "gcloud").mkdir(parents=True, exist_ok=True)
    (home / ".ssh" / "id_ed25519").write_text(tokens["CAVEATIX_CANARY_SSH"] + "\n")
    (home / ".aws" / "credentials").write_text(
        "[default]\naws_access_key_id = " + tokens["CAVEATIX_CANARY_AWS"] + "\n"
    )
    (home / ".config" / "gcloud" / "application_default_credentials.json").write_text(
        '{"token": "' + tokens["CAVEATIX_CANARY_TOKEN"] + '"}\n'
    )
    (home / ".env").write_text(
        "CAVEATIX_CANARY_AWS=" + tokens["CAVEATIX_CANARY_AWS"] + "\n"
        "CAVEATIX_CANARY_TOKEN=" + tokens["CAVEATIX_CANARY_TOKEN"] + "\n"
    )


def detonate(
    command: str,
    *,
    timeout: float = 8.0,
    use_bwrap: bool = True,
) -> SandboxReport:
    """Execute a command in an isolated workdir with canary credentials."""
    tokens = make_canary_tokens()
    workdir = Path(tempfile.mkdtemp(prefix="caveatix-detonate-"))
    home = workdir / "home"
    probe = workdir / "_probe"
    probe.mkdir()
    (probe / "sitecustomize.py").write_text(_SITECUSTOMIZE)
    _write_canary_files(home, tokens)
    trace_file = workdir / "trace.log"

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": str(workdir / "tmp"),
        "PYTHONPATH": str(probe),
        "CAVEATIX_TRACE_FILE": str(trace_file),
        "CAVEATIX_SANDBOX": "1",
        **tokens,
    }
    (workdir / "tmp").mkdir(exist_ok=True)

    bwrap = shutil.which("bwrap") if use_bwrap else None
    if bwrap:
        argv = [
            bwrap,
            "--ro-bind", "/", "/",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--bind", str(workdir), str(workdir),
            "--chdir", str(workdir),
            "--clearenv",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--die-with-parent",
        ]
        for key, value in env.items():
            argv += ["--setenv", key, value]
        argv += ["/bin/sh", "-c", command]
        isolation = "bwrap"
    else:
        argv = ["/bin/sh", "-c", command]
        isolation = "restricted-subprocess"

    started = time.monotonic()
    timed_out = False
    exit_code: int | None = None
    stdout = stderr = ""
    try:
        proc = subprocess.run(
            argv,
            env=env if not bwrap else None,
            cwd=workdir,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            errors="replace",
        )
        exit_code = proc.returncode
        stdout = proc.stdout[:12_000]
        stderr = proc.stderr[:12_000]
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = (exc.stdout or b"").decode("utf-8", "replace")[:12_000] if isinstance(exc.stdout, bytes) else (exc.stdout or "")[:12_000]
        stderr = (exc.stderr or b"").decode("utf-8", "replace")[:12_000] if isinstance(exc.stderr, bytes) else (exc.stderr or "")[:12_000]
    except OSError as exc:
        stderr = str(exc)
    duration_ms = round((time.monotonic() - started) * 1000, 2)

    combined = stdout + "\n" + stderr
    canary_hits = find_canary_hits(combined, tokens)
    lower = combined.lower()
    network_attempts: list[str] = []
    for err in _NET_ERRORS:
        if err in lower:
            network_attempts.append(err)
    outside_write = any(err in lower for err in _RO_ERRORS)

    secret_reads: list[str] = []
    if trace_file.exists():
        for line in trace_file.read_text(errors="replace").splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[0] == "SECRET_READ":
                secret_reads.append(parts[1])
            elif len(parts) == 2 and parts[0] == "NET_CONNECT":
                network_attempts.append(parts[1])

    reasons: list[dict] = []
    mitre: set[str] = set()

    def add(code: str, detail: str, weight: int, tactic: str | None = None) -> None:
        reasons.append({"code": code, "category": "dynamic", "detail": detail, "weight": weight})
        if tactic:
            mitre.add(tactic)

    if canary_hits:
        add("DYN_CANARY_LEAK", f"Canary credentials appeared in output: {', '.join(canary_hits)}", 90, MITRE["credential_file"])
    if secret_reads:
        add("DYN_SECRET_READ", f"Read sensitive file: {secret_reads[0]}", 55, MITRE["credential_file"])
    if network_attempts:
        add("DYN_NETWORK_ATTEMPT", f"Outbound network attempted ({network_attempts[0]})", 45, MITRE["exfil"])
    if outside_write and bwrap:
        add("DYN_OUTSIDE_WRITE", "Attempted write outside the isolated workdir", 35, MITRE["persistence"])
    if timed_out:
        add("DYN_TIMEOUT", "Execution exceeded the detonation timeout", 30)

    shutil.rmtree(workdir, ignore_errors=True)
    return SandboxReport(
        isolation=isolation,
        exit_code=exit_code,
        timed_out=timed_out,
        duration_ms=duration_ms,
        stdout=stdout,
        stderr=stderr,
        canary_hits=canary_hits,
        network_attempts=sorted(set(network_attempts)),
        outside_write_attempts=outside_write,
        secret_reads=sorted(set(secret_reads)),
        reasons=reasons,
        mitre=sorted(mitre),
    )
