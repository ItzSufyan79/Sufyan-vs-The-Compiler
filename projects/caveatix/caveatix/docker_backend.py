"""Opt-in Docker sandbox backend (Linux with sudo install, or macOS Colima/Desktop).

Docker is stronger for full-repo / unknown-package detonation but heavier
(~300 ms-2 s startup) and needs an ext4 Docker data-root on the 1 TB HDD on
Hades (exFAT cannot host overlay2). It is never the default for fast per-command
gating; select with CAVEATIX_SANDBOX_BACKEND=docker or backend="docker".

The container runs with no network, read-only root, all capabilities dropped,
memory/PID limits, and only the temporary workdir mounted read-write. Real
~/.ssh, ~/.env, and cloud credentials are never mounted.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from .sandbox import _run_argv


class DockerBackend:
    name = "docker"

    def __init__(self, image: str = "python:3.12-slim"):
        self.image = image

    @staticmethod
    def available() -> bool:
        return shutil.which("docker") is not None

    def run(
        self,
        command: str,
        *,
        workdir: Path,
        env: dict[str, str],
        timeout: float,
        extra_ro_binds: tuple[Path, ...] = (),
    ) -> tuple[int | None, bool, str, str]:
        docker = shutil.which("docker")
        if docker is None:
            return None, False, "", "docker CLI not installed (opt-in backend; use bwrap on Hades)"
        argv = [
            docker, "run", "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=1g",
            "--pids-limit=128",
            "--tmpfs=/tmp:rw,size=64m",
            f"--mount=type=bind,src={workdir},dst=/work",
            "-w", "/work",
        ]
        for target in extra_ro_binds:
            if target.is_file():
                argv += [f"--mount=type=bind,src={target},dst={target},readonly"]
        argv += [
        ]
        for key, value in env.items():
            if key in {"HOME", "TMPDIR", "PYTHONPATH", "_CVX_TRACE", "PATH",
                       "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY"}:
                if key == "HOME":
                    value = "/work/home"
                elif key == "TMPDIR":
                    value = "/work/tmp"
                elif key == "PYTHONPATH":
                    value = "/work/_probe"
                elif key == "_CVX_TRACE":
                    value = "/work/trace.log"
                argv += ["-e", f"{key}={value}"]
        argv += [self.image, "/bin/sh", "-c", command]
        return _run_argv(argv, env=None, timeout=timeout)
