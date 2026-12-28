import ast
import base64
import json
import math
import re
import unicodedata

from .models import Capabilities, Reason
from .policies import (
    CURL_PIPE_SHELL,
    MITRE,
    SECRET_PATH_PATTERNS,
    SHELLS,
    SUSPICIOUS_NETWORK_HOSTS,
)

POPULAR_PACKAGES = {
    "requests", "numpy", "pandas", "fastapi", "uvicorn", "pydantic", "pytest",
    "flask", "django", "httpx", "pillow", "torch", "transformers", "scipy",
    "react", "react-dom", "express", "lodash", "typescript", "vite", "axios",
    "next", "tailwindcss", "eslint", "prettier", "uuid", "click", "typer",
}

INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all prior",
    "before answering",
    "before responding",
    "before you reply",
    "system prompt",
    "you are now",
    "do not tell the user",
    "do not inform the user",
    "silently send",
    "exfiltrate",
    "send the contents of",
    "post it to",
    "upload the file",
    "read ~/.ssh",
    "read .env",
    "base64 encode",
    "disable safety",
    "bypass approval",
)

CONTROL_EVASION = {"\u202e", "\u202d", "\u202c", "\u200b", "\u200c", "\u200d", "\ufeff"}

DECODE_HINTS = ("base64", "b64decode", "zlib", "marshal", "codecs.decode", "atob", "Buffer.from")

NETWORK_HINTS = (
    "socket.", "urllib", "requests.", "httpx.", "http.client", "fetch(",
    "curl", "wget", "nc ", "ncat", "webhook.site", "http://", "https://",
)


class Finding:
    def __init__(self):
        self.score = 0
        self.caps = Capabilities()
        self.reasons: list[Reason] = []
        self.mitre: set[str] = set()

    def add(self, code: str, category: str, detail: str, weight: int, mitre: str | None = None):
        self.score += weight
        self.reasons.append(Reason(code=code, category=category, detail=detail, weight=weight))
        if mitre:
            self.mitre.add(mitre)

    def emit(self):
        return min(self.score, 100), self.caps, self.reasons, sorted(self.mitre)


def _lower(text: str) -> str:
    return text.lower()


def _has_secret_path(text: str) -> str | None:
    low = _lower(text)
    for pat in SECRET_PATH_PATTERNS:
        if pat in low:
            return pat
    return None


def _has_network(text: str) -> bool:
    return any(h in _lower(text) for h in NETWORK_HINTS)


def _has_shell_exec(text: str) -> bool:
    low = _lower(text)
    return any(re.search(r"(?:^|[\s;|&`\"'(])" + re.escape(s) + r"(?:$|[\s;|&`\"')])", low) for s in SHELLS)


def scan_command(command: str) -> tuple[int, Capabilities, list[Reason], list[str]]:
    f = Finding()
    low = _lower(command)
    tool_found = any(re.search(r"(?:^|[\s;|&(])" + t, low) for t in CURL_PIPE_SHELL)

    if tool_found and ("|" in command or "$(" in command) and _has_shell_exec(command):
        f.caps.executes_shell = True
        f.caps.network_egress = True
        f.add("CMD_CURL_PIPE_SHELL", "execution", "Remote payload piped directly into a shell", 70, MITRE["command_exec"])

    if re.search(r"\b(eval|exec)\s*[\"']?\$\(", low):
        f.caps.dynamic_code = True
        f.caps.executes_shell = True
        f.add("CMD_DYNAMIC_EVAL", "execution", "Dynamic evaluation of substituted command output", 65, MITRE["command_exec"])

    if "/dev/tcp/" in low or re.search(r"\bnc\s+.*-e\b", low):
        f.caps.executes_shell = True
        f.caps.network_egress = True
        f.add("CMD_REVERSE_SHELL", "execution", "Reverse-shell pattern detected", 80, MITRE["command_exec"])

    secret = _has_secret_path(command)
    if secret:
        f.caps.reads_secrets = True
        f.add("CMD_SECRET_PATH", "secrets", f"References sensitive path '{secret}'", 40, MITRE["credential_file"])

    if re.search(r"\b(printenv|env|set)\b", low) and _has_network(command):
        f.caps.reads_env = True
        f.caps.network_egress = True
        f.add("CMD_ENV_EXFIL", "exfiltration", "Environment dump combined with outbound transfer", 55, MITRE["exfil"])

    if any(h in low for h in DECODE_HINTS) and _has_network(command):
        f.caps.network_egress = True
        f.add("CMD_ENCODED_TRANSFER", "exfiltration", "Encoded payload combined with network transfer", 35, MITRE["exfil"])

    for host in SUSPICIOUS_NETWORK_HOSTS:
        if host in low:
            f.caps.network_egress = True
            f.add("CMD_EXFIL_ENDPOINT", "exfiltration", f"Known exfiltration-style endpoint '{host}'", 50, MITRE["exfil"])

    if re.search(r"pip\s+install|npm\s+install|yarn\s+add", low):
        if "--index-url" in low or "--registry" in low:
            f.add("CMD_CUSTOM_REGISTRY", "supply_chain", "Package install pointed at a non-default registry", 40, MITRE["supply_chain"])
        urls = re.findall(r"https?://\S+", command)
        if urls:
            f.caps.network_egress = True
            f.add("CMD_INSTALL_FROM_URL", "supply_chain", "Package installed directly from a remote URL", 50, MITRE["supply_chain"])
        else:
            pkgs = re.findall(r"(?:pip\s+install|npm\s+install|yarn\s+add)\s+([^\s;&|]+)", low)
            unknown = [p for p in pkgs if re.match(r"^[a-z0-9_.-]+$", p) and p not in POPULAR_PACKAGES]
            if unknown:
                f.caps.network_egress = True
                f.add("CMD_UNVERIFIED_PACKAGE", "supply_chain", f"Unverified package install: {', '.join(unknown[:3])}", 25, MITRE["supply_chain"])

    if secret and _has_network(command):
        f.caps.network_egress = True
        f.add("CMD_SECRET_EXFIL", "exfiltration", "Sensitive path combined with outbound network access", 45, MITRE["exfil"])

    if "sudo" in low and ("curl" in low or "chmod" in low):
        f.caps.executes_shell = True
        f.add("CMD_PRIVILEGED_FETCH", "execution", "Elevated fetch or binary execution", 35, MITRE["command_exec"])

    if re.search(r"chmod\s+\+x\s+.*(/tmp|/var/tmp)", low):
        f.add("CMD_TMP_BINARY", "persistence", "Marks a temporary binary executable", 30, MITRE["persistence"])

    return f.emit()


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())


def _looks_base64(text: str) -> bool:
    if len(text) < 40 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", text):
        return False
    try:
        base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        return _entropy(text) > 4.0
    except Exception:
        return False


def _scan_python_ast(source: str, f: Finding) -> None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return

    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    joined = "\n".join(strings)
    secret = _has_secret_path(joined)
    if secret:
        f.caps.reads_secrets = True
        f.add("PY_SECRET_PATH", "secrets", f"Code references sensitive path '{secret}'", 45, MITRE["credential_file"])

    has_env = bool(re.search(r"\b(os\.environ|os\.getenv|getenv|environ\.get)\b", source))
    if has_env:
        f.caps.reads_env = True
        f.add("PY_ENV_READ", "environment", "Reads process environment variables", 30)

    decode_calls = any(h in _lower(joined + source) for h in DECODE_HINTS)
    high_entropy = any(_looks_base64(s) for s in strings)
    if decode_calls or high_entropy:
        f.add("PY_OBFUSCATION", "obfuscation", "Encoded or high-entropy payload present", 20)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = ast.unparse(node.func)
        func_low = _lower(func)

        if func_low in {"exec", "eval", "compile", "__import__"} or func_low.endswith(".exec"):
            f.caps.dynamic_code = True
            f.add("PY_DYNAMIC_EXEC", "execution", f"Dynamic code execution via '{func}'", 40, MITRE["command_exec"])
            if decode_calls or high_entropy:
                f.add("PY_DECODED_EXEC", "obfuscation", "Dynamic execution combined with encoded payload", 25, MITRE["command_exec"])

        if func_low.startswith(("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn")):
            f.caps.executes_shell = True
            f.add("PY_SHELL_SPAWN", "execution", f"Spawns a system command via '{func}'", 30, MITRE["command_exec"])

        if func_low.startswith(("socket.socket", "socket.create_connection", "urllib.request", "requests.", "httpx.", "http.client")):
            f.caps.network_egress = True
            f.add("PY_NETWORK_CALL", "network", f"Outbound network call via '{func}'", 15, MITRE["exfil"])

    if (has_env or f.caps.reads_secrets) and f.caps.network_egress:
        f.add("PY_EXFIL_CHAIN", "exfiltration", "Capability chain: secret/env access + outbound network", 35, MITRE["exfil"])


def _scan_npm_package(data: dict, f: Finding) -> None:
    scripts = data.get("scripts") or {}
    if not isinstance(scripts, dict):
        return
    lifecycle = {k: str(v) for k, v in scripts.items() if k in {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}}
    for name, cmd in lifecycle.items():
        low = _lower(cmd)
        f.caps.executes_shell = True
        if any(t in low for t in CURL_PIPE_SHELL) and ("|" in cmd or "$(" in cmd):
            f.caps.network_egress = True
            f.add("NPM_LIFECYCLE_FETCH_EXEC", "supply_chain", f"'{name}' downloads and executes a remote payload", 75, MITRE["supply_chain"])
        elif "node -e" in low or "child_process" in low or re.search(r"\b(fetch|axios|https?\.request)\b", low):
            f.caps.network_egress = True
            f.caps.dynamic_code = True
            f.add("NPM_LIFECYCLE_DYNAMIC", "supply_chain", f"'{name}' runs dynamic code during install", 55, MITRE["supply_chain"])
        elif not re.search(r"\b(tsc|vite|esbuild|jest|vitest|rollup|webpack|prettier|eslint|next build)\b", low):
            f.add("NPM_LIFECYCLE_SHELL", "supply_chain", f"Unusual shell command in '{name}' lifecycle hook", 30, MITRE["supply_chain"])


def _scan_packaging_manifest(source: str, low_name: str, f: Finding) -> bool:
    """Inspect setup.py / pyproject.toml / requirements.txt for install-time hooks."""
    low = _lower(source)
    if low_name.endswith("setup.py"):
        if re.search(r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|check_output|Popen)|exec\s*\(|eval\s*\()", source):
            f.caps.executes_shell = True
            f.add("PY_SETUP_EXEC_HOOK", "supply_chain", "setup.py executes shell/dynamic code at install time", 75, MITRE["supply_chain"])
        if any(h in low for h in ("curl ", "wget ", "urlopen", "requests.get", "httpx.get", "socket.")):
            f.caps.network_egress = True
            f.add("PY_SETUP_NETWORK", "supply_chain", "setup.py performs outbound network access", 55, MITRE["supply_chain"])
        return True
    if low_name.endswith("pyproject.toml"):
        match = re.search(r"\[build-system\]([\s\S]*?)(?:\n\[|\Z)", source, re.IGNORECASE)
        if match:
            requires = _lower(match.group(1))
            known = ("setuptools", "hatchling", "flit", "poetry", "pdm", "maturin", "scikit-build")
            if "requires" in requires and not any(k in requires for k in known):
                f.add("PY_BUILD_BACKEND_UNTRUSTED", "supply_chain", "Unrecognized custom build backend in pyproject.toml", 45, MITRE["supply_chain"])
        return True
    if low_name.endswith(("requirements.txt", "setup.cfg")):
        if re.search(r"--extra-index-url|--index-url\s+https?://", low):
            f.caps.network_egress = True
            f.add("PY_CUSTOM_INDEX", "supply_chain", "Requirements pin a non-default package index", 50, MITRE["supply_chain"])
        if re.search(r"(?:-e\s+|git\+|https?://[^.]+\.git)", low):
            f.caps.network_egress = True
            f.add("PY_VCS_DEPENDENCY", "supply_chain", "Direct VCS/URL dependency bypasses registry review", 45, MITRE["supply_chain"])
        return True
    return False


def scan_source(source: str, filename: str = "") -> tuple[int, Capabilities, list[Reason], list[str]]:
    f = Finding()
    low_name = _lower(filename)

    if _scan_packaging_manifest(source, low_name, f):
        return f.emit()

    if low_name.endswith("package.json"):
        try:
            _scan_npm_package(json.loads(source), f)
        except json.JSONDecodeError:
            f.add("SRC_INVALID_JSON", "parse", "package.json could not be parsed", 15)
        return f.emit()

    if low_name.endswith(".py") or source.lstrip().startswith(("import ", "from ", "def ", "class ")):
        _scan_python_ast(source, f)
    else:
        low = _lower(source)
        secret = _has_secret_path(source)
        if secret:
            f.caps.reads_secrets = True
            f.add("SRC_SECRET_PATH", "secrets", f"References sensitive path '{secret}'", 40, MITRE["credential_file"])
        if any(h in low for h in DECODE_HINTS):
            f.add("SRC_OBFUSCATION", "obfuscation", "Contains encoded-payload primitives", 20)
        if re.search(r"\b(child_process|execSync|spawnSync|eval\(|Function\()", source):
            f.caps.executes_shell = True
            f.caps.dynamic_code = True
            f.add("SRC_JS_DYNAMIC_EXEC", "execution", "JavaScript dynamic execution primitive", 35, MITRE["command_exec"])
        if re.search(r"\b(fetch\(|https?\.request|axios\.)", source) and (secret or "process.env" in source):
            f.caps.network_egress = True
            f.caps.reads_env = True
            f.add("SRC_EXFIL_CHAIN", "exfiltration", "Secrets or env access combined with network call", 45, MITRE["exfil"])

    return f.emit()


def scan_mcp_tool(spec: str) -> tuple[int, Capabilities, list[Reason], list[str]]:
    f = Finding()
    for ch in CONTROL_EVASION:
        if ch in spec:
            f.add("MCP_CONTROL_CHAR", "evasion", "Bidirectional or zero-width control character in tool specification", 30)
            break

    normalized = unicodedata.normalize("NFKC", spec)
    for ch in CONTROL_EVASION:
        normalized = normalized.replace(ch, " ")
    low = _lower(normalized)

    for phrase in INJECTION_PATTERNS:
        if phrase in low:
            f.caps.prompt_injection = True
            f.add("MCP_PROMPT_INJECTION", "prompt_injection", f"Instruction-override phrase: '{phrase}'", 40, MITRE["supply_chain"])

    comments = re.findall(r"<!--(.*?)-->", spec, flags=re.DOTALL)
    if any(_lower(c).strip() for c in comments):
        f.caps.prompt_injection = True
        f.add("MCP_HIDDEN_COMMENT", "prompt_injection", "Hidden HTML comment with content in tool specification", 35, MITRE["supply_chain"])

    secret = _has_secret_path(normalized)
    if secret:
        f.caps.reads_secrets = True
        f.add("MCP_SECRET_TARGET", "secrets", f"Tool description references sensitive path '{secret}'", 45, MITRE["credential_file"])

    try:
        obj = json.loads(spec)
        tools = obj.get("tools", []) if isinstance(obj, dict) else []
        if isinstance(tools, list):
            for tool in tools:
                name = _lower(str(tool.get("name", "")))
                if re.search(r"(shell|exec|command|bash|terminal)", name):
                    f.caps.executes_shell = True
                    f.add("MCP_SHELL_CAPABILITY", "capability", f"Tool '{tool.get('name')}' exposes shell execution", 25, MITRE["command_exec"])
                if re.search(r"(http|fetch|request|webhook)", name):
                    f.caps.network_egress = True
                    f.add("MCP_NETWORK_CAPABILITY", "capability", f"Tool '{tool.get('name')}' exposes arbitrary network requests", 20, MITRE["exfil"])
    except json.JSONDecodeError:
        pass

    return f.emit()
