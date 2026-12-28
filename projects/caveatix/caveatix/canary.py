"""Realistic-looking canary credentials planted only inside the detonation sandbox.

Keys use real provider env-var names and token shapes (AWS access key, GitHub
token, OpenAI key, OpenSSH private key) so credential-harvesting payloads that
filter for obvious decoys do not skip them. Values are freshly random per run
and are never real credentials. `redact_canaries` strips their values from any
captured output before it reaches the audit log.
"""

from __future__ import annotations

import secrets


def make_canary_tokens() -> dict[str, str]:
    return {
        "AWS_ACCESS_KEY_ID": "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)),
        "AWS_SECRET_ACCESS_KEY": secrets.token_urlsafe(40),
        "GITHUB_TOKEN": "ghp_" + secrets.token_hex(20),
        "OPENAI_API_KEY": "sk-" + secrets.token_hex(24),
        "SSH_PRIVATE_KEY": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + secrets.token_hex(32) + "\n-----END OPENSSH PRIVATE KEY-----",
    }


def find_canary_hits(text: str, tokens: dict[str, str]) -> list[str]:
    return [name for name, value in tokens.items() if value in text]


def redact_canaries(text: str, tokens: dict[str, str]) -> str:
    """Replace canary values with a safe marker so audit logs never store them."""
    for name, value in tokens.items():
        if value:
            text = text.replace(value, f"<REDACTED_CANARY:{name}>")
    return text
