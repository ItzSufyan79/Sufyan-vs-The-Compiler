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
