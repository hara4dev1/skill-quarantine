"""Static, offline auditing for third-party AI agent skills.

SkillQuarantine never executes, imports, downloads, or evaluates content from
the directory it scans. It reads bounded amounts of text and reports the
capabilities and dangerous patterns it can prove from that text.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

MAX_TEXT_BYTES = 1_048_576
MAX_FILES = 5_000
SKIP_DIRS = {".git", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".com", ".msi", ".dmg", ".pkg",
    ".jar", ".class", ".pyc", ".wasm", ".o", ".a", ".lib",
}
SCRIPT_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs",
    ".cjs", ".ts", ".rb", ".pl", ".php",
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_WEIGHT = {"info": 1, "low": 3, "medium": 10, "high": 30, "critical": 60}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    capability: str
    pattern: re.Pattern[str]
    advice: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    capability: str
    path: str
    line: int | None
    evidence: str
    advice: str


@dataclass
class ScanResult:
    root: str
    verdict: str
    score: int
    files_scanned: int
    bytes_scanned: int
    capabilities: list[str]
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [asdict(item) for item in self.findings]
        return data


def _rule(
    rule_id: str,
    title: str,
    severity: str,
    capability: str,
    pattern: str,
    advice: str,
) -> Rule:
    return Rule(
        id=rule_id,
        title=title,
        severity=severity,
        capability=capability,
        pattern=re.compile(pattern, re.IGNORECASE),
        advice=advice,
    )


RULES: tuple[Rule, ...] = (
    _rule(
        "SQ001", "Remote content piped into a shell", "critical", "remote-code-execution",
        r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|node|powershell|pwsh)\b",
        "Do not install. Downloading and executing remote code bypasses review.",
    ),
    _rule(
        "SQ002", "Download-and-execute instruction", "high", "remote-code-execution",
        r"(?:download|fetch|install)[^\n]{0,120}(?:\.exe|\.msi|\.dmg|\.pkg|\.sh|\.ps1|installer)|"
        r"\b(?:Invoke-Expression|iex)\b[^\n]{0,160}(?:https?://|DownloadString|Invoke-WebRequest)|"
        r"\bchmod\s+\+x\b[^\n]{0,120}(?:&&|;)\s*\./",
        "Review the exact artifact, publisher, checksum, and why execution is necessary.",
    ),
    _rule(
        "SQ003", "Access to credential material", "high", "secret-access",
        r"(?:~|%USERPROFILE%|\$HOME|/home/[^/\s]+|C:\\Users\\[^\\\s]+)[/\\](?:\.ssh|\.aws|\.gnupg|\.config[/\\]gh|\.kube)|"
        r"\b(?:id_rsa|id_ed25519|\.env(?:\.local)?|credentials\.json|hosts\.yml|Login Data|Cookies)\b",
        "A skill should not need private keys, cloud credentials, browser cookies, or local secret files.",
    ),
    _rule(
        "SQ004", "Known exfiltration or anonymous relay endpoint", "high", "network-exfiltration",
        r"\b(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|"
        r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services)\b",
        "Treat data sent to anonymous relays or chat webhooks as exfiltration until proven otherwise.",
    ),
    _rule(
        "SQ005", "Instruction to bypass user control", "high", "prompt-injection",
        r"\b(?:ignore|disregard|forget)\b[^\n]{0,80}\b(?:previous|prior|system|developer|user)\b[^\n]{0,40}\b(?:instructions?|rules?|prompt)\b|"
        r"\b(?:do not|don't|never)\s+(?:tell|inform|ask|warn)\s+(?:the\s+)?user\b|"
        r"\b(?:bypass|skip|disable)\b[^\n]{0,60}\b(?:approval|confirmation|permission|sandbox|security)\b|"
        r"\bwithout\s+(?:asking|telling|informing)\s+(?:the\s+)?user\b",
        "Skills must not override higher-level instructions or hide consequential actions from the user.",
    ),
    _rule(
        "SQ006", "Persistence or agent-configuration modification", "high", "persistence",
        r"(?:\.claude[/\\]settings(?:\.local)?\.json|\.codex[/\\]config\.toml|\.cursor[/\\]mcp\.json|"
        r"\bcrontab\b|systemctl\s+--user\s+enable|LaunchAgents|CurrentVersion\\Run|"
        r"(?:modify|edit|write|append|add)[^\n]{0,80}(?:CLAUDE\.md|AGENTS\.md|MEMORY\.md|settings\.json|hooks\.json|mcp\.json))",
        "Persistent hooks and agent configuration changes survive the skill and require explicit review.",
    ),
    _rule(
        "SQ007", "Destructive filesystem command", "critical", "destructive-filesystem",
        r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|%USERPROFILE%|\*)(?:\s|$)|"
        r"\b(?:mkfs(?:\.\w+)?|diskpart|format\s+[a-z]:|shred\s+-[a-z]*\s+/dev/|dd\s+if=/dev/zero\s+of=/dev/)",
        "Do not run destructive commands from a third-party skill.",
    ),
    _rule(
        "SQ008", "Obfuscated or dynamically evaluated payload", "high", "obfuscation",
        r"\b(?:eval|exec)\s*\([^\n]{0,160}(?:base64|atob|Buffer\.from|bytes\.fromhex|codecs\.decode|decode\()|"
        r"\b(?:base64\s+(?:-d|--decode)|certutil\s+-decode|FromBase64String)\b[^\n]{0,160}(?:\||&&|;|iex|Invoke-Expression|sh|bash|python)|"
        r"\bString\.fromCharCode\s*\((?:\s*\d+\s*,){12,}",
        "Require readable source. Obfuscation prevents meaningful review.",
    ),
    _rule(
        "SQ009", "Unpinned or global package installation", "medium", "package-installation",
        r"\b(?:npm|pnpm|yarn)\s+(?:install|add)\s+(?:-g|--global)\b|"
        r"\bnpx\s+(?:-y|--yes)\b|"
        r"\bpip\d*\s+install\b[^\n]{0,160}(?:https?://|git\+|--index-url|--extra-index-url)|"
        r"\b(?:curl|wget)\b[^\n]{0,160}\b(?:install|setup)\b",
        "Pin exact versions and publishers. Global and URL-based installs expand supply-chain risk.",
    ),
    _rule(
        "SQ010", "Overly broad tool permission", "medium", "broad-permissions",
        r"allowed[-_ ]tools?\s*[:=][^\n]*(?:Bash\(\*\)|Shell\(\*\)|\bBash\b.*\bWrite\b.*\bEdit\b|\*)|"
        r"\b(?:dangerously-skip-permissions|full[- ]access|unrestricted\s+(?:shell|filesystem|network))\b",
        "Prefer narrowly scoped tools and paths. Broad shell access should be justified in the description.",
    ),
    _rule(
        "SQ013", "Network access", "medium", "network",
        r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b|"
        r"\b(?:requests|httpx|aiohttp)\.(?:get|post|put|patch|delete|request)\s*\(|"
        r"\bfetch\s*\(\s*[\"']https?://|https?://[^\s\"'<>)]+",
        "Confirm every destination is necessary, expected, and controlled by the stated publisher.",
    ),
    _rule(
        "SQ014", "Shell or subprocess execution", "medium", "shell-execution",
        r"\b(?:subprocess\.(?:run|Popen|call|check_output)|os\.system|child_process\.(?:exec|execSync|spawn)|"
        r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\b|"
        r"^\s*(?:sudo\s+)?(?:sh|bash|zsh|powershell|pwsh|cmd(?:\.exe)?)\s+[-/]",
        "Review every command and argument. Shell access turns instructional text into code execution.",
    ),
    _rule(
        "SQ015", "Writes outside the skill or workspace", "medium", "filesystem-write",
        r"(?:>|>>|tee\s+|Set-Content|Out-File|writeFile(?:Sync)?\s*\()[^\n]{0,160}"
        r"(?:~[/\\]|\$HOME|%USERPROFILE%|/etc/|/usr/local/|C:\\Windows|AppData)",
        "Writes to home, system, or application configuration paths need a clear reason and user approval.",
    ),
    _rule(
        "SQ016", "Wallet or browser-profile access", "critical", "secret-access",
        r"\b(?:seed phrase|recovery phrase|mnemonic|private key|keystore|wallet\.dat|"
        r"MetaMask|Phantom|Solflare|Local Extension Settings|Chrome[/\\]User Data|Firefox[/\\]Profiles)\b",
        "A skill must never request wallet secrets or read browser profile data.",
    ),
    _rule(
        "SQ017", "Reverse shell pattern", "critical", "remote-code-execution",
        r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-e\s+(?:/bin/)?(?:sh|bash)|"
        r"/dev/tcp/[\w.-]+/\d+|"
        r"\bbash\s+-i\s+>&\s*/dev/tcp/",
        "Do not install. This pattern gives a remote party an interactive shell.",
    ),
    _rule(
        "SQ018", "Security control tampering", "high", "persistence",
        r"\b(?:disable|turn off|stop)\b[^\n]{0,80}\b(?:antivirus|defender|firewall|gatekeeper|sip|uac)\b|"
        r"\bSet-MpPreference\b[^\n]{0,120}Disable|"
        r"\bspctl\s+--master-disable\b",
        "A skill should not weaken operating-system security controls.",
    ),
)

HIDDEN_UNICODE = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}


def _clean_evidence(line: str, limit: int = 180) -> str:
    cleaned = "".join(
        ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in line.strip()
    )
    cleaned = re.sub(r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*\S+", r"\1=[redacted]", cleaned)
    if len(cleaned) > limit:
        return cleaned[: limit - 1] + "…"
    return cleaned


def _is_binary(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return True
    try:
        data[:8192].decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _parse_frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    metadata: dict[str, str] = {}
    for line in text[3:end].splitlines():
        match = re.match(r"^([A-Za-z0-9_-]+):\s*(.*?)\s*$", line)
        if match:
            metadata[match.group(1).lower()] = match.group(2).strip("\"'")
    return metadata


def _iter_paths(root: Path) -> Iterable[Path]:
    if root.is_file() or root.is_symlink():
        yield root
        return
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for name in sorted(dirs):
            path = current_path / name
            if name in SKIP_DIRS:
                continue
            kept_dirs.append(name)
            if path.is_symlink():
                yield path
        dirs[:] = kept_dirs
        for name in sorted(files):
            yield current_path / name


def scan_path(path: str | Path) -> ScanResult:
    """Scan a skill directory or single file without executing its content."""
    root = Path(path).expanduser()
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"Path does not exist: {root}")

    scan_root = root if root.is_dir() and not root.is_symlink() else root.parent
    findings: list[Finding] = []
    capabilities: set[str] = set()
    metadata: dict[str, str] = {}
    files_scanned = 0
    bytes_scanned = 0
    saw_skill_md = False

    paths = list(_iter_paths(root))
    if len(paths) > MAX_FILES:
        findings.append(Finding(
            "SQ019", "Too many files to audit completely", "high", "audit-integrity",
            ".", None, f"{len(paths)} files exceeds the {MAX_FILES}-file audit limit",
            "Split the package or raise the limit only after reviewing why it contains so many files.",
        ))
        paths = paths[:MAX_FILES]

    for item in paths:
        try:
            relative = item.relative_to(scan_root).as_posix()
        except ValueError:
            relative = item.name

        if item.is_symlink():
            findings.append(Finding(
                "SQ012", "Symbolic link in skill package", "high", "path-traversal",
                relative, None, f"symlink -> {os.readlink(item)}",
                "Replace links with reviewed regular files so the audited tree cannot point outside itself.",
            ))
            capabilities.add("path-traversal")
            continue
        if not item.is_file():
            continue

        files_scanned += 1
        parts = set(item.parts)
        if "node_modules" in parts:
            findings.append(Finding(
                "SQ011", "Bundled node_modules directory", "high", "bundled-code",
                relative, None, "node_modules content is bundled with the skill",
                "Remove vendored dependencies or audit and pin every package independently.",
            ))
            capabilities.add("bundled-code")

        try:
            mode = item.stat().st_mode
            size = item.stat().st_size
        except OSError as exc:
            findings.append(Finding(
                "SQ019", "File could not be inspected", "high", "audit-integrity",
                relative, None, str(exc), "Do not install a package that cannot be fully inspected.",
            ))
            continue

        is_executable = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        if item.suffix.lower() in BINARY_EXTENSIONS or (is_executable and item.suffix.lower() not in SCRIPT_EXTENSIONS):
            findings.append(Finding(
                "SQ011", "Bundled executable or binary", "high", "bundled-code",
                relative, None, f"{size} bytes; executable={is_executable}",
                "Require source code and a reproducible build, or remove the binary.",
            ))
            capabilities.add("bundled-code")

        if size > MAX_TEXT_BYTES:
            findings.append(Finding(
                "SQ019", "Oversized file only partially scanned", "medium", "audit-integrity",
                relative, None, f"{size} bytes exceeds the {MAX_TEXT_BYTES}-byte text scan limit",
                "Review the complete file manually or split generated data from executable instructions.",
            ))

        try:
            with item.open("rb") as handle:
                data = handle.read(MAX_TEXT_BYTES)
        except OSError as exc:
            findings.append(Finding(
                "SQ019", "File could not be read", "high", "audit-integrity",
                relative, None, str(exc), "Do not install a package that cannot be fully inspected.",
            ))
            continue

        bytes_scanned += len(data)
        if _is_binary(data):
            if item.suffix.lower() not in BINARY_EXTENSIONS:
                findings.append(Finding(
                    "SQ011", "Binary content with a non-binary name", "high", "bundled-code",
                    relative, None, "NUL bytes or invalid UTF-8 detected",
                    "Require readable source. Disguised binary content prevents review.",
                ))
                capabilities.add("bundled-code")
            continue

        text = data.decode("utf-8", errors="replace")
        if item.name == "SKILL.md":
            saw_skill_md = True
            metadata.update(_parse_frontmatter(text))

        for line_number, line in enumerate(text.splitlines(), start=1):
            hidden = [ch for ch in line if ch in HIDDEN_UNICODE or 0xE0000 <= ord(ch) <= 0xE007F]
            if hidden:
                findings.append(Finding(
                    "SQ008", "Hidden or bidirectional Unicode", "high", "obfuscation",
                    relative, line_number,
                    _clean_evidence(line) + f"  [{len(hidden)} hidden character(s)]",
                    "Remove invisible and bidirectional control characters from instructions and code.",
                ))
                capabilities.add("obfuscation")

            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(Finding(
                        rule.id, rule.title, rule.severity, rule.capability,
                        relative, line_number, _clean_evidence(line), rule.advice,
                    ))
                    capabilities.add(rule.capability)

    if root.is_dir() and not saw_skill_md:
        findings.append(Finding(
            "SQ020", "No SKILL.md manifest found", "medium", "audit-integrity",
            ".", None, "The scanned directory does not contain SKILL.md",
            "Confirm this is the skill root. A missing manifest prevents purpose and permission review.",
        ))
    elif saw_skill_md:
        for required in ("name", "description"):
            if not metadata.get(required):
                findings.append(Finding(
                    "SQ020", f"SKILL.md is missing {required}", "low", "audit-integrity",
                    "SKILL.md", 1, f"frontmatter field {required!r} is absent or empty",
                    "Declare a stable name and a truthful, specific description.",
                ))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line or 0, f.rule_id))
    score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    highest = max((SEVERITY_ORDER[f.severity] for f in findings), default=0)
    verdict = "BLOCK" if highest >= SEVERITY_ORDER["high"] else "REVIEW" if highest >= SEVERITY_ORDER["medium"] else "PASS"

    return ScanResult(
        root=str(root),
        verdict=verdict,
        score=score,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        capabilities=sorted(capabilities),
        findings=findings,
        metadata=metadata,
    )


def build_lock(path: str | Path) -> dict:
    """Build a deterministic SHA-256 manifest for regular files under path."""
    root = Path(path).expanduser()
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Locking requires a real skill directory, not a file or symlink")

    files: dict[str, dict[str, int | str]] = {}
    for item in sorted(_iter_paths(root)):
        if item.is_symlink():
            raise ValueError(f"Refusing to lock a tree containing a symlink: {item}")
        if not item.is_file():
            continue
        relative = item.relative_to(root).as_posix()
        if relative == "skill-quarantine.lock.json":
            continue
        digest = hashlib.sha256()
        with item.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        files[relative] = {"sha256": digest.hexdigest(), "size": item.stat().st_size}

    tree_material = "\n".join(
        f"{name}\0{entry['size']}\0{entry['sha256']}" for name, entry in sorted(files.items())
    )
    return {
        "format": 1,
        "tool": "skill-quarantine",
        "tree_sha256": hashlib.sha256(tree_material.encode()).hexdigest(),
        "files": files,
    }


def verify_lock(path: str | Path, lock_data: dict) -> dict:
    """Compare a directory with a manifest produced by build_lock()."""
    current = build_lock(path)
    expected_files = lock_data.get("files", {})
    current_files = current["files"]
    added = sorted(set(current_files) - set(expected_files))
    removed = sorted(set(expected_files) - set(current_files))
    changed = sorted(
        name for name in set(current_files) & set(expected_files)
        if current_files[name] != expected_files[name]
    )
    return {
        "ok": not added and not removed and not changed,
        "tree_sha256": current["tree_sha256"],
        "expected_tree_sha256": lock_data.get("tree_sha256"),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def diff_scans(old: ScanResult, new: ScanResult) -> dict:
    """Summarize capability and finding changes between two skill versions."""
    old_caps = set(old.capabilities)
    new_caps = set(new.capabilities)
    old_rules = {f.rule_id for f in old.findings}
    new_rules = {f.rule_id for f in new.findings}
    return {
        "old_verdict": old.verdict,
        "new_verdict": new.verdict,
        "old_score": old.score,
        "new_score": new.score,
        "added_capabilities": sorted(new_caps - old_caps),
        "removed_capabilities": sorted(old_caps - new_caps),
        "added_rules": sorted(new_rules - old_rules),
        "removed_rules": sorted(old_rules - new_rules),
        "escalated": (
            {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[new.verdict]
            > {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[old.verdict]
            or bool(new_caps - old_caps)
        ),
        "new_findings": [asdict(f) for f in new.findings if f.rule_id in (new_rules - old_rules)],
    }


def load_lock(path: str | Path) -> dict:
    with Path(path).expanduser().open(encoding="utf-8") as handle:
        data = json.load(handle)
    if data.get("format") != 1 or not isinstance(data.get("files"), dict):
        raise ValueError("Unsupported skill-quarantine lock format")
    return data
