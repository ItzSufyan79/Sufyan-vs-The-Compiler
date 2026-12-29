import re

BLOCK_THRESHOLD = 65
REVIEW_THRESHOLD = 30

MITRE = {
    "supply_chain": "T1195.002",
    "command_exec": "T1059",
    "credential_file": "T1552.001",
    "exfil": "T1567",
    "persistence": "T1547",
}

SECRET_PATH_PATTERNS = (
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".aws/credentials",
    ".config/gcloud",
    ".env",
    "id_rsa",
    "credentials.json",
    "authorized_keys",
)

CURL_PIPE_SHELL = (
    "curl", "wget", "fetch", "invoke-webrequest", "iwr"
)

SHELLS = ("bash", "sh", "zsh", "dash", "powershell", "pwsh", "cmd")

SUSPICIOUS_NETWORK_HOSTS = (
    "webhook.site", "requestbin", "pastebin.com", "ngrok.io",
    "discord.com/api/webhooks", "hooks.slack.com",
)

# ---------------------------------------------------------------------------
# Layer 1: fast-path allowlist and destructive/evasion rules
# ---------------------------------------------------------------------------

# Commands that are safe to pass through without booting a sandbox.
# Each regular expression anchors to a complete command segment.
BENIGN_COMMAND_PATTERNS = (
    r"^(?:git\s+(?:status|diff|log|branch|show|remote\s+-v|rev-parse|blame|grep)\b.*)$",
    r"^(?:ls|pwd|whoami|date|uname|echo|printf|true|false|clear|cd)\b.*$",
    r"^(?:cat|head|tail|wc|sort|uniq|grep|rg|find)\b[^|;&$`]*$",
    r"^(?:pytest|python3?\s+-m\s+pytest|npm\s+(?:test|run\s+(?:build|lint|test))|"
    r"yarn\s+(?:test|build|lint)|make(?:\s+\w+)?|cargo\s+test|go\s+test)\b[^|;&$`]*$",
    r"^(?:python3?\s+--version|node\s+--version|npm\s+--version|git\s+--version)$",
)

# Local destruction does not need a canary credential to be dangerous.
# These rules close the "canary blind spot" for destructive developer actions.
DESTRUCTIVE_LOCAL_RULES: tuple[tuple[str, str, int, str, str | None], ...] = (
    (
        "CMD_DESTRUCTIVE_RM",
        r"\brm\s+(?:-[a-zA-Z]*[rfRF]+|--recursive\b).*(?:/\S*|\$\{?HOME\}?|~|\*|\.)",
        85,
        "Recursive/forced deletion targeting a broad or sensitive path",
        MITRE["persistence"],
    ),
    (
        "CMD_RM_FORCE",
        r"\brm\s+(?:-[a-zA-Z]*[fF]+|--force\b)\s+\S+",
        45,
        "Forced file deletion without confirmation",
        None,
    ),
    (
        "CMD_FORCE_PUSH",
        r"\bgit\s+push\b.*(?:--force(?:-with-lease)?|(?<!\w)-f(?!\w))",
        75,
        "Force-push rewrites shared git history",
        MITRE["persistence"],
    ),
    (
        "CMD_HARD_RESET",
        r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*[fd])",
        60,
        "Discards local work or untracked files",
        None,
    ),
    (
        "CMD_DISK_WIPE",
        r"\b(?:mkfs(?:\.\w+)?|wipefs|shred|dd\s+if=.*of=/dev/|chmod\s+-R\s+777)\b",
        85,
        "Disk, filesystem, or permission destruction",
        MITRE["persistence"],
    ),
    (
        "CMD_SYSTEM_CONTROL",
        r"\b(?:shutdown|reboot|poweroff|halt|systemctl\s+(?:stop|disable)|killall)\b",
        65,
        "Host or service control action",
        None,
    ),
)

# Commands that try to detect or outlast a short detonation window.
# Keep these narrow: ordinary developer commands that merely mention Caveatix,
# sandbox, or bwrap in a path/argument are NOT evasion. Match actual probes
# (container marker files, sandbox binary lookups, sandbox env vars).
SANDBOX_EVASION_PATTERNS = (
    (r"\bsleep\s+(?:[3-9]\d|[1-9]\d{2,})\b", "Long sleep exceeds short detonation windows"),
    (
        r"/\.dockerenv\b|/run/\.containerenv\b|/proc/(?:1|self)/(?:cgroup|mountinfo|environ)\b",
        "Container marker check",
    ),
    (
        r"\b(?:which|command\s+-v|type|whereis|locate)\s+[^|;&]*\b(?:bwrap|bubblewrap|firejail|nsjail|containerd|podman)\b",
        "Sandbox binary probe",
    ),
    (
        r"\$\{?(?:SANDBOX|CONTAINER|DOCKER_CONTAINER|BWRAP|PODMAN|KUBERNETES_SERVICE|CAVEATIX_SANDBOX)[A-Z_]*\b",
        "Sandbox environment variable probe",
    ),
    (r"\benv\s*\|\s*grep\b|\bprintenv\b", "Environment reconnaissance"),
)


def find_destructive_rules(command: str) -> list[tuple[str, str, int, str | None]]:
    """Return (code, detail, weight, mitre) for each local-destruction rule hit."""
    hits: list[tuple[str, str, int, str | None]] = []
    for code, pattern, weight, detail, mitre in DESTRUCTIVE_LOCAL_RULES:
        if re.search(pattern, command, re.IGNORECASE):
            hits.append((code, detail, weight, mitre))
    return hits
