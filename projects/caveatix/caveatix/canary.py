import secrets


def make_canary_tokens() -> dict[str, str]:
    return {
        "CAVEATIX_CANARY_AWS": f"AKIACVX{secrets.token_hex(12)}",
        "CAVEATIX_CANARY_TOKEN": f"cvx_canary_{secrets.token_hex(16)}",
        "CAVEATIX_CANARY_SSH": f"-----BEGIN CAVEATIX CANARY KEY-----{secrets.token_hex(8)}",
    }


def find_canary_hits(text: str, tokens: dict[str, str]) -> list[str]:
    return [name for name, value in tokens.items() if value in text]
