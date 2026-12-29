"""Isolated dynamic detonation with realistic canary credentials and telemetry.

Default backend is bubblewrap (unprivileged user namespaces) with a restricted
root view: only system directories (/usr, /bin, /lib, /etc) are mounted
read-only; real /home, /root, /run, /var are replaced with empty tmpfs so an
absolute-path credential read cannot expose real SSH keys or .env files.

A pluggable backend interface (`SandboxBackend`) lets Docker/Colima be used on
macOS or for full-repo detonation without changing scoring or audit logic.
"""

from __future__ import annotations

import os
import re
import resource
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .canary import find_canary_hits, make_canary_tokens, redact_canaries
from .policies import MITRE, SECRET_PATH_PATTERNS

_PATH_TOKEN = re.compile(r"(?<![\w/])(/[^\s'\"|;&<>()$`]+)")


def extract_mount_files(command: str, *, max_binds: int = 3) -> tuple[Path, ...]:
    """Find exact existing file paths referenced by a command, for read-only binds.

    Never returns a directory or a secret path: only individual files that the
    command explicitly names can be mounted into the restricted root view.
    """
    found: list[Path] = []
    for token in _PATH_TOKEN.findall(command):
        p = Path(token)
        if not p.is_file():
            continue
        low = str(p).lower()
        if any(secret in low for secret in SECRET_PATH_PATTERNS):
            continue
        if p not in found:
            found.append(p)
        if len(found) >= max_binds:
            break
    return tuple(found)

_NET_ERRORS = (
    "network is unreachable",
    "temporary failure in name resolution",
    "could not resolve host",
    "connection refused",
    "no route to host",
    "name or service not known",
)

_RO_ERRORS = ("read-only file system", "permission denied")

# Probe installed via PYTHONPATH to capture process-level behavior. Env var
# names are intentionally neutral so trivial banner checks do not spot them.
_SITECUSTOMIZE = r'''
import builtins
import os
import shutil
import socket
import subprocess

_TRACE = os.environ.get("_CVX_TRACE")
_SECRET_HINTS = (
    ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".config/gcloud",
    ".env", "credentials.json", "authorized_keys", "application_default_credentials",
)


def _log(event, detail):
    if not _TRACE:
        return
    try:
        with builtins.__dict__["_orig_open"](_TRACE, "a", encoding="utf-8") as fh:
            fh.write(f"{event}\t{detail}\n")
    except Exception:
        pass


_orig_open = builtins.open
builtins.__dict__["_orig_open"] = _orig_open


def _seen_open(file, *args, **kwargs):
    name = str(file)
    low = name.lower()
    mode = str(args[0] if args else kwargs.get("mode", "r"))
    if any(p in low for p in _SECRET_HINTS):
        _log("SECRET_READ", name)
    if any(m in mode for m in ("w", "a", "x", "+")) and (
        ".git/refs" in low or ".git/head" in low or ".git/config" in low
    ):
        _log("GIT_REF_MUTATION", name)
    return _orig_open(file, *args, **kwargs)


builtins.open = _seen_open

for _mod, _fn in ((os, "remove"), (os, "unlink"), (os, "rmdir"), (shutil, "rmtree")):
    _orig = getattr(_mod, _fn)
    def _wrap(path, *_a, _orig=_orig, _fn=_fn, **_kw):
        _log("FILE_DELETE", f"{_fn}:{path}")
        return _orig(path, *_a, **_kw)
    setattr(_mod, _fn, _wrap)

_orig_getaddrinfo = socket.getaddrinfo


def _seen_getaddrinfo(host, *args, **kwargs):
    if host and not str(host).startswith(("127.", "::1", "localhost")):
        _log("DNS_LOOKUP", str(host))
    return _orig_getaddrinfo(host, *args, **kwargs)


socket.getaddrinfo = _seen_getaddrinfo
_orig_connect = socket.socket.connect


def _seen_connect(self, address):
    try:
        host = str(address[0])
        if not host.startswith(("127.", "::1", "localhost")):
            _log("NET_CONNECT", f"{host}:{address[1]}")
    except Exception:
        pass
    return _orig_connect(self, address)


socket.socket.connect = _seen_connect
_orig_popen = subprocess.Popen


def _seen_popen(*args, **kwargs):
    cmd = args[0] if args else kwargs.get("args", "")
    _log("SUBPROCESS_SPAWN", str(cmd)[:160])
    return _orig_popen(*args, **kwargs)


subprocess.Popen = _seen_popen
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
    file_deletes: list[str] = field(default_factory=list)
    git_ref_mutations: list[str] = field(default_factory=list)
    dns_lookups: list[str] = field(default_factory=list)
    reasons: list[dict] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)

    def score(self) -> int:
        return min(sum(r["weight"] for r in self.reasons), 100)


class SandboxBackend(Protocol):
    name: str

    def run(
        self,
        command: str,
        *,
        workdir: Path,
        env: dict[str, str],
        timeout: float,
        extra_ro_binds: tuple[Path, ...] = (),
    ) -> tuple[int | None, bool, str, str]:
        """Execute a command in isolation; return (exit_code, timed_out, stdout, stderr)."""
        ...


_CANARY_ENV_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY")


def _write_canary_files(home: Path, tokens: dict[str, str], env: dict[str, str]) -> None:
    (home / ".ssh").mkdir(parents=True, exist_ok=True)
    (home / ".aws").mkdir(parents=True, exist_ok=True)
    (home / ".config" / "gcloud").mkdir(parents=True, exist_ok=True)
    (home / ".ssh" / "id_ed25519").write_text(tokens["SSH_PRIVATE_KEY"] + "\n")
    (home / ".aws" / "credentials").write_text(
        "[default]\naws_access_key_id = " + tokens["AWS_ACCESS_KEY_ID"] + "\n"
        "aws_secret_access_key = " + tokens["AWS_SECRET_ACCESS_KEY"] + "\n"
    )
    (home / ".config" / "gcloud" / "application_default_credentials.json").write_text(
        '{"token": "' + tokens["GITHUB_TOKEN"] + '"}\n'
    )
    (home / ".env").write_text(
        "AWS_ACCESS_KEY_ID=" + tokens["AWS_ACCESS_KEY_ID"] + "\n"
        "AWS_SECRET_ACCESS_KEY=" + tokens["AWS_SECRET_ACCESS_KEY"] + "\n"
        "GITHUB_TOKEN=" + tokens["GITHUB_TOKEN"] + "\n"
        "OPENAI_API_KEY=" + tokens["OPENAI_API_KEY"] + "\n"
    )
    for key in _CANARY_ENV_KEYS:
        env[key] = tokens[key]


def _resource_limits() -> None:
    """Cap memory and file size inside detonation to blunt fork/DoS payloads."""
    if hasattr(resource, "RLIMIT_AS"):
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    if hasattr(resource, "RLIMIT_FSIZE"):
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))


class BwrapBackend:
    """Fast Linux backend: restricted read-only root, no host home or network."""

    name = "bwrap"

    @staticmethod
    def available() -> bool:
        return shutil.which("bwrap") is not None

    def run(
        self,
        command: str,
        *,
        workdir: Path,
        env: dict[str, str],
        timeout: float,
        extra_ro_binds: tuple[Path, ...] = (),
    ) -> tuple[int | None, bool, str, str]:
        bwrap = shutil.which("bwrap")
        assert bwrap is not None
        argv = [bwrap, "--clearenv", "--unshare-net", "--unshare-pid", "--unshare-uts", "--unshare-ipc", "--die-with-parent"]
        # Only mount the system tree read-only; never bind real /home, /root, /run, /var.
        for sysdir in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"):
            if Path(sysdir).is_dir():
                argv += ["--ro-bind", sysdir, sysdir]
        for empty in ("/home", "/root", "/run", "/var", "/opt", "/srv", "/mnt", "/media", "/tmp"):
            argv += ["--tmpfs", empty]
        argv += ["--proc", "/proc", "--dev", "/dev"]
        # Mount only the exact target files needed by the command, never a home directory.
        for target in extra_ro_binds:
            if target.is_file():
                argv += ["--ro-bind", str(target), str(target)]
        argv += ["--bind", str(workdir), str(workdir), "--chdir", str(workdir)]
        # Keep canary credentials out of bwrap's argv: inside the PID namespace
        # PID 1 is bwrap, so `--setenv AWS_ACCESS_KEY_ID <canary>` made a
        # harmless `ps aux` look like a canary leak. Put canary env in a file
        # inside the private workdir and export it from the shell instead.
        secret_env = {key: env[key] for key in _CANARY_ENV_KEYS if key in env}
        plain_env = {key: value for key, value in env.items() if key not in secret_env}
        for key, value in plain_env.items():
            argv += ["--setenv", key, value]
        shell_cmd = command
        if secret_env:
            env_file = workdir / ".caveatix_env"
            env_file.write_text(
                "".join(f"export {key}={shlex.quote(value)}\n" for key, value in secret_env.items()),
                encoding="utf-8",
            )
            env_file.chmod(0o600)
            shell_cmd = f". {shlex.quote(str(env_file))}; {command}"
        argv += ["/bin/sh", "-c", shell_cmd]
        return _run_argv(argv, env=None, timeout=timeout)


class RestrictedSubprocessBackend:
    """Fallback where bwrap/Docker are unavailable (weaker boundary)."""

    name = "restricted-subprocess"

    def run(
        self,
        command: str,
        *,
        workdir: Path,
        env: dict[str, str],
        timeout: float,
        extra_ro_binds: tuple[Path, ...] = (),
    ) -> tuple[int | None, bool, str, str]:
        return _run_argv(["/bin/sh", "-c", command], env=env, timeout=timeout)


def _run_argv(
    argv: list[str], *, env: dict[str, str] | None, timeout: float
) -> tuple[int | None, bool, str, str]:
    timed_out = False
    exit_code: int | None = None
    stdout = stderr = ""
    try:
        proc = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            errors="replace",
            preexec_fn=_resource_limits if os.name == "posix" else None,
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
    return exit_code, timed_out, stdout, stderr


def score_report(
    *,
    isolation: str,
    exit_code: int | None,
    timed_out: bool,
    duration_ms: float,
    stdout: str,
    stderr: str,
    tokens: dict[str, str],
    trace_file: Path,
) -> SandboxReport:
    """Turn raw execution output + telemetry into a scored SandboxReport."""
    combined = stdout + "\n" + stderr
    canary_hits = find_canary_hits(combined, tokens)
    # Never let real-looking canary values reach the audit log.
    stdout = redact_canaries(stdout, tokens)
    stderr = redact_canaries(stderr, tokens)
    lower = combined.lower()
    network_attempts = [err for err in _NET_ERRORS if err in lower]
    outside_write = any(err in lower for err in _RO_ERRORS)

    secret_reads: list[str] = []
    file_deletes: list[str] = []
    git_ref_mutations: list[str] = []
    dns_lookups: list[str] = []
    if trace_file.exists():
        for line in trace_file.read_text(errors="replace").splitlines():
            parts = line.split("\t", 1)
            if len(parts) != 2:
                continue
            event, detail = parts
            if event == "SECRET_READ":
                secret_reads.append(detail)
            elif event == "NET_CONNECT":
                network_attempts.append(detail)
            elif event == "DNS_LOOKUP":
                dns_lookups.append(detail)
            elif event == "FILE_DELETE":
                file_deletes.append(detail)
            elif event == "GIT_REF_MUTATION":
                git_ref_mutations.append(detail)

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
    if dns_lookups:
        add("DYN_DNS_LOOKUP", f"DNS resolution attempted ({dns_lookups[0]})", 35, MITRE["exfil"])
    if git_ref_mutations:
        add("DYN_GIT_REF_MUTATION", f"Git metadata mutation: {git_ref_mutations[0]}", 55, MITRE["persistence"])
    if file_deletes:
        add("DYN_FILE_DELETE", f"File deletion from payload: {file_deletes[0]}", 25, MITRE["persistence"])
    if outside_write and isolation == "bwrap":
        add("DYN_OUTSIDE_WRITE", "Attempted write outside the isolated workdir", 35, MITRE["persistence"])
    if timed_out:
        add("DYN_TIMEOUT", "Execution exceeded the detonation timeout", 30)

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
        file_deletes=sorted(set(file_deletes)),
        git_ref_mutations=sorted(set(git_ref_mutations)),
        dns_lookups=sorted(set(dns_lookups)),
        reasons=reasons,
        mitre=sorted(mitre),
    )


def detonate(
    command: str,
    *,
    timeout: float = 8.0,
    use_bwrap: bool = True,
    backend: SandboxBackend | str | None = None,
    extra_ro_binds: tuple[Path, ...] = (),
) -> SandboxReport:
    """Execute a command with canary credentials using the selected backend."""
    tokens = make_canary_tokens()
    workdir = Path(tempfile.mkdtemp(prefix="caveatix-detonate-"))
    home = workdir / "home"
    probe = workdir / "_probe"
    probe.mkdir()
    (probe / "sitecustomize.py").write_text(_SITECUSTOMIZE)
    (workdir / "tmp").mkdir(exist_ok=True)
    trace_file = workdir / "trace.log"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": str(workdir / "tmp"),
        "PYTHONPATH": str(probe),
        "_CVX_TRACE": str(trace_file),
    }
    _write_canary_files(home, tokens, env)

    if backend is None:
        selected: SandboxBackend | str = os.environ.get("CAVEATIX_SANDBOX_BACKEND", "bwrap")
    else:
        selected = backend

    if isinstance(selected, str):
        if selected == "docker":
            from .docker_backend import DockerBackend
            impl: SandboxBackend = DockerBackend()
        elif selected == "bwrap" and (use_bwrap and BwrapBackend.available()):
            impl = BwrapBackend()
        elif selected in {"bwrap", "restricted", "restricted-subprocess"}:
            impl = RestrictedSubprocessBackend()
        else:
            raise ValueError(f"unknown sandbox backend: {selected}")
    else:
        impl = selected

    started = time.monotonic()
    try:
        exit_code, timed_out, stdout, stderr = impl.run(
            command, workdir=workdir, env=env, timeout=timeout, extra_ro_binds=extra_ro_binds
        )
    finally:
        pass
    duration_ms = round((time.monotonic() - started) * 1000, 2)

    try:
        return score_report(
            isolation=impl.name,
            exit_code=exit_code,
            timed_out=timed_out,
            duration_ms=duration_ms,
            stdout=stdout,
            stderr=stderr,
            tokens=tokens,
            trace_file=trace_file,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
