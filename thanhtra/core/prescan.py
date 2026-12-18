#!/usr/bin/env python3
"""Deterministic evidence collector for Thanh Tra.

This script gives the LLM stable "eyes and hands" before reasoning:
- inventory files and language counts
- collect security hot spots mapped to the 24 canonical rule IDs
- mask possible secrets
- collect git-history secret signals without printing secret values
- run dependency audit tools when already available

It does not decide final vulnerabilities. The agent must still read context and
apply L1-L4 reasoning from the skill rules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


VENDORED_PARTS = {
    ".git",
    ".next",
    ".nuxt",
    ".venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "__pycache__",
    "thanhtra-reports",
    "Pods",
    "Carthage",
    "DerivedData",
    ".build",
}

TEXT_SUFFIXES = {
    ".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".php", ".phtml", ".rb", ".java", ".rs", ".cs", ".kt", ".kts",
    ".swift", ".plist", ".xcconfig", ".entitlements",
    ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".conf",
    ".sh", ".bash", ".zsh", ".sql", ".md", ".txt", ".dockerfile",
}

DOC_SUFFIXES = {".md", ".mdx", ".rst", ".adoc", ".txt"}
CONFIG_SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
                   ".plist", ".xcconfig", ".entitlements"}
SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".sql"}

LANG_EXTS = {
    "python": {".py", ".pyw"},
    "typescript": {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"},
    "go": {".go"},
    "php": {".php", ".phtml"},
    "ruby": {".rb"},
    "java": {".java"},
    "rust": {".rs"},
    "swift": {".swift"},
    "csharp": {".cs"},
    "kotlin": {".kt", ".kts"},
    # .sh/.bash/.zsh cũng nằm trong SCRIPT_SUFFIXES; classify_file ưu tiên
    # SOURCE nên từ v0.12 shell được đếm như ngôn ngữ chính thức (overlay riêng)
    "shell": {".sh", ".bash", ".zsh"},
}

SOURCE_SUFFIXES = set().union(*LANG_EXTS.values())

DEPENDENCY_FILES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock",
    "go.mod", "go.sum", "composer.json", "composer.lock", "Gemfile.lock",
    "Cargo.toml", "Cargo.lock",
    "Package.swift", "Package.resolved", "Podfile", "Podfile.lock",
}

SECRET_PATTERNS = [
    ("HARDCODED-SECRET", "anthropic", re.compile(r"sk-ant-[A-Za-z0-9_\-]{40,}")),
    ("HARDCODED-SECRET", "openai", re.compile(r"sk-[A-Za-z0-9]{48}")),
    ("HARDCODED-SECRET", "aws", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("HARDCODED-SECRET", "github-pat", re.compile(r"gh[pous]_[A-Za-z0-9]{36}")),
    ("HARDCODED-SECRET", "google-api", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("HARDCODED-SECRET", "telegram-bot", re.compile(r"\b\d{8,12}:[A-Za-z0-9_\-]{35}\b")),
    ("HARDCODED-SECRET", "stripe", re.compile(r"sk_(live|test)_[A-Za-z0-9]{24,}")),
    ("HARDCODED-SECRET", "slack", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")),
    (
        "HARDCODED-SECRET",
        "generic-secret-assignment",
        re.compile(
            r"(?i)(api[_-]?key|apikey|secret|password|passwd|token|jwt[_-]?secret|private[_-]?key)"
            r"\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=]{24,})['\"]"
        ),
    ),
]

HOTSPOT_PATTERNS = {
    "SQL-INJECTION": [
        r"execute\s*\(\s*f[\"']",
        r"execute\s*\(\s*[\"'][^\"']*[\"']\s*%",
        r"execute\s*\(\s*[\"'][^\"']*[\"']\s*\+",
        r"text\s*\(\s*f[\"']",
        r"\.raw\s*\(\s*f[\"']",
        r"\.query\s*\(\s*`[^`]*\$\{",
        r"db\.(Query|Exec|QueryRow)\s*\(\s*fmt\.Sprintf",
    ],
    "XSS": [
        r"dangerouslySetInnerHTML",
        r"v-html\s*=",
        r"\.innerHTML\s*=",
        r"document\.write\s*\(",
        r"\|\s*safe\b",
        r"Html\.Raw\s*\(",
    ],
    "IDOR": [
        r"findById\s*\(\s*req\.(params|body|query)",
        r"Model\.objects\.get\s*\(\s*id\s*=",
        r"SELECT .* WHERE id\s*=",
        r"router\.(get|put|patch|delete)\s*\([^)]*:id",
    ],
    "SLOPSQUATTING": [
        r"^\s*import\s+[A-Za-z_][A-Za-z0-9_]*",
        r"^\s*from\s+[A-Za-z_][A-Za-z0-9_]*\s+import",
        r"^\s*import .* from [\"'][^\"'./][^\"']*[\"']",
        r"require\s*\(\s*[\"'][^\"'./][^\"']*[\"']\s*\)",
    ],
    "BRUTE-FORCE": [
        # word-bounded: bare "auth"/"reset" matched "author", "git reset"
        r"\b(login|log_in|signin|sign_in|signIn|logIn|password|passwd|otp|2fa|totp|"
        r"reset_?password|resetPassword|forgot_?password|forgotPassword|verify_?code)\b",
    ],
    "MASS-ASSIGNMENT": [
        r"\*\*request\.",
        r"fields\s*=\s*[\"']__all__[\"']",
        r"extra\s*=\s*[\"']allow[\"']",
        r"setattr\s*\([^,]+,\s*\w+",
        r"\.update\s*\(\s*\*\*",
    ],
    "INSECURE-DESERIALIZATION": [
        r"pickle\.loads?\s*\(",
        r"yaml\.load\s*\(",
        r"marshal\.loads?\s*\(",
        r"jsonpickle\.decode\s*\(",
        r"\beval\s*\(",
        r"\bexec\s*\(",
    ],
    "SSRF": [
        r"requests\.(get|post|put|delete|request)\s*\(",
        r"httpx\.(get|post|request|AsyncClient)",
        r"fetch\s*\(",
        r"axios\.(get|post|request)\s*\(",
        r"urlopen\s*\(",
    ],
    "PATH-TRAVERSAL": [
        r"open\s*\([^)]*(request|req\.|params|query|body)",
        r"send_file\s*\(",
        r"send_from_directory\s*\(",
        r"fs\.(readFile|writeFile|createReadStream)\s*\(",
        # bare "../" matched every relative import: only inside a path call
        r"(open|readFile|join|resolve|sendFile|send_file)\s*\([^)]*\.\./",
    ],
    "CSRF": [
        r"csrf_exempt",
        r"WTF_CSRF_ENABLED\s*=\s*False",
        r"csrf\s*:\s*false",
        r"SameSite=None",
    ],
    "BROKEN-ACCESS-CONTROL": [
        # bare delete/update matched every CRUD line
        r"\b(admin|isAdmin|is_admin|role|roles|permission|permissions|tenant_?id|tenantId|"
        r"owner_?id|ownerId|user_?id|userId)\b",
        r"ports\s*:",
        r"\d+\.\d+\.\d+\.\d+:\d+:\d+",
    ],
    "WEAK-PASSWORD-HASHING": [
        r"hashlib\.(md5|sha1|sha256|sha512)\s*\(",
        r"crypto\.createHash\s*\(\s*[\"'](md5|sha1|sha256|sha512)[\"']",
        r"\bmd5\s*\(",
        r"password\s*==",
    ],
    "JWT-NONE-ALGORITHM": [
        r"jwt\.decode\s*\(",
        r"algorithms\s*=\s*\[[^\]]*[\"']none[\"']",
        r"verify_signature\s*:\s*False",
    ],
    "CORS-MISCONFIG": [
        r"allow_origins\s*=\s*\[\s*[\"']\*[\"']",
        r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True",
        r"Access-Control-Allow-Origin.*\*",
        r"cors\s*\(\s*\)",
    ],
    "UNRESTRICTED-FILE-UPLOAD": [
        r"request\.files",
        r"req\.file",
        r"multer\s*\(",
        r"move_uploaded_file\s*\(",
        r"\.save\s*\(",
        r"upload",
    ],
    "VERBOSE-ERROR-DEBUG-MODE": [
        r"debug\s*=\s*True",
        r"DEBUG\s*=\s*True",
        r"FastAPI\s*\([^)]*debug\s*=\s*True",
        r"traceback\.format_exc\s*\(",
        r"err\.stack",
        r"breakpoint\s*\(",
        r"set_trace\s*\(",
    ],
    "MISSING-RATE-LIMIT": [
        r"\b(login|signin|sign_in|signIn|otp|reset_?password|resetPassword|forgot_?password|"
        r"send_?(email|sms|otp)|sendEmail|sendSms|webhook)\b",
    ],
    "RACE-CONDITION": [
        r"(balance|wallet|credit|stock|inventory|quota|coupon|water_ml)",
        r"SELECT .* FOR UPDATE",
        r"\.transaction\s*\(",
        # bare "+=" / "x = y + z" dropped: matched every concatenation
        r"\b(balance|credits?|stock|quota)\s*(\+=|-=)",
    ],
    "OUTDATED-DEPENDENCY": [
        r"^(fastapi|starlette|python-dotenv|django|flask|requests|pyyaml|urllib3|jinja2|werkzeug)==",
        r"\"(lodash|jquery|axios|next|express)\"",
    ],
    "COMMAND-INJECTION": [
        r"subprocess\.(run|call|Popen|check_output|check_call)\s*\(",
        r"shell\s*=\s*True",
        r"os\.system\s*\(",
        r"os\.popen\s*\(",
        r"child_process\.exec\s*\(",
        r"exec\.Command\s*\(\s*[\"'](sh|bash|cmd)",
        # shell scripts — persistence/exec sinks mà LLM hay skim qua
        r"(\$HOME|~)/\.(zshrc|bashrc|bash_profile|zprofile)",
        r"\beval\s+\"?\$",
        r"\b(ba|z)?sh\s+-c\s+[\"']",
        r"\b(curl|wget)\b[^|;\n]*\|\s*(sudo\s+)?(ba|z)?sh\b",
    ],
    "PROMPT-INJECTION": [
        r"(system_prompt|system_message|instructions?)\s*\+",
        r"(system_prompt|system_message|system|instructions?)\s*=\s*f[\"']",
        r"role\s*[:=]\s*[\"']system[\"']",
        r"\.(chat|messages|responses|completions)\.(create|completions)\s*\(",
        r"\b(ChatCompletion|generate_content|invoke)\s*\(",
        r"\btools\s*=\s*\[",
        r"\b(tool_calls|function_call|tool_use)\b",
        r"(similarity_search|as_retriever|vector_?store)",
        r"(user_knowledge|user_facts|user_memory|memory)\b.*\b(insert|update|upsert|save|store)\b",
    ],
    "EXCEPTION-MISHANDLING": [
        # broad/bare catch — the swallow point; specific `except X:` is NOT flagged
        r"except\s*:\s*",
        r"except\s+(Exception|BaseException)\s*(\bas\b\s*\w+\s*)?:",
        r"except[^\n:]*:\s*pass\b",
        r"contextlib\.suppress\s*\(",
        r"catch\s*\([^)]*\)\s*\{\s*\}",
        r"catch\s*\{\s*\}",
        r"\.catch\s*\(\s*\(\s*\)\s*=>\s*\{?\s*\}?\s*\)",
        r"rescue\s+nil\b",
        r"recover\s*\(\s*\)",
    ],
    "INSECURE-RANDOMNESS": [
        r"Math\.random\s*\(",
        r"random\.(random|randint|randrange|choice|choices|sample|getrandbits|shuffle)\s*\(",
        r"\bmt_rand\s*\(|\bmt_srand\s*\(|\buniqid\s*\(",
        r"\bmath/rand\b",
        r"\bnew\s+Random\s*\(",
    ],
}


def run(cmd: list[str], cwd: Path, timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:  # noqa: BLE001
        return 127, "", str(exc)


# Artifact do chính Thanh Tra sinh ra — scan lại sẽ tạo feedback loop (hotspot rác,
# fingerprint đổi giữa các lần chạy).
TOOL_ARTIFACT_NAMES = {".thanhtra-pre-scan.json", ".vbsec-pre-scan.json", ".anhsec-pre-scan.json"}
TOOL_ARTIFACT_DIRS = {
    "thanhtra-reports", "vbsec-reports", "anhsec-reports",
    ".thanhtra-tmp", ".vbsec-tmp",
}


def is_tool_artifact(path: Path) -> bool:
    if path.name in TOOL_ARTIFACT_NAMES:
        return True
    return any(part in TOOL_ARTIFACT_DIRS for part in path.parts)


def is_vendored(path: Path) -> bool:
    if is_tool_artifact(path):
        return True
    return any(part in VENDORED_PARTS for part in path.parts)


def is_text_candidate(path: Path) -> bool:
    if path.name in DEPENDENCY_FILES or path.name.startswith(".env"):
        return True
    suffix = path.suffix.lower()
    return suffix in TEXT_SUFFIXES or path.name in {"Dockerfile", ".gitignore", ".htaccess"}


DOC_DIRS = {"docs", "doc", "Archive", "archive", "documentation"}
TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|__mocks__|fixtures?|e2e|cypress|playwright|blackbox)(/|$)"
    r"|\.(test|spec|stories)\.[cm]?[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.(py|go)$"
)


def classify_file(rel: str) -> str:
    path = Path(rel)
    name = path.name
    suffix = path.suffix.lower()
    parts = set(path.parts)
    if parts & DOC_DIRS and name not in DEPENDENCY_FILES:
        # docs/*.py, docs/*.sql: old experiments and notes, not shipped code
        return "documentation"
    if name in DEPENDENCY_FILES:
        return "dependency"
    if name.startswith(".env"):
        return "secret-config"
    if name in {"Dockerfile", ".dockerignore"} or name.startswith("docker-compose"):
        return "deploy-config"
    if ".github" in parts or name in {".gitignore", ".htaccess"}:
        return "repo-config"
    if suffix in SOURCE_SUFFIXES:
        return "test" if TEST_RE.search(rel) else "source"
    if suffix in SCRIPT_SUFFIXES:
        return "script"
    if suffix in CONFIG_SUFFIXES:
        return "config"
    if suffix in DOC_SUFFIXES or "docs" in parts:
        return "documentation"
    return "other"


def file_kind_counts(files: Iterable[str]) -> dict[str, int]:
    return dict(Counter(classify_file(f) for f in files))


def is_hotspot_candidate(rel: str) -> bool:
    return classify_file(rel) in {"source", "script", "config", "test"}


# N1: the per-rule cap is filled in this order, so app code is never crowded
# out by config/tests that sort first alphabetically (seen on a large Next.js app).
KIND_PRIORITY = {"source": 0, "script": 1, "config": 2, "test": 3}

# Keyword-only rules: a keyword in a JSON/TOML/YAML value says nothing; scan code only.
KEYWORD_RULES = {"BRUTE-FORCE", "BROKEN-ACCESS-CONTROL", "MISSING-RATE-LIMIT", "RACE-CONDITION"}

COMMENT_RE = re.compile(r"^\s*(//|#(?!!)|\*|/\*|--|<!--)")

IMPORT_JS_RE = re.compile(r"""(?:^\s*import\s.*?from\s+|^\s*import\s+|require\s*\(\s*)["']([^"'./][^"']*)["']""")
IMPORT_PY_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w]*)[\w.]*\s+import|import\s+([A-Za-z_][\w]*))")

NODE_BUILTINS = {
    "assert", "buffer", "child_process", "cluster", "crypto", "dgram", "dns", "events", "fs",
    "http", "http2", "https", "module", "net", "os", "path", "perf_hooks", "process",
    "querystring", "readline", "stream", "string_decoder", "timers", "tls", "tty", "url",
    "util", "v8", "vm", "worker_threads", "zlib", "async_hooks", "inspector", "test",
}


def declared_packages(root: Path, files: list[str]) -> tuple[set[str], set[str]]:
    """npm and Python package names the repo declares (any manifest in the tree)."""
    npm: set[str] = set()
    py: set[str] = set()
    for rel in files:
        name = Path(rel).name
        if name == "package.json":
            try:
                data = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            if isinstance(data.get("name"), str):
                npm.add(data["name"])
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(data.get(key), dict):
                    npm.update(data[key])
        elif name in {"requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"} or (
            name.startswith("requirements") and name.endswith(".txt")
        ):
            for line in read_lines(root / rel):
                for m in re.finditer(r"['\"]?([A-Za-z0-9][A-Za-z0-9_.\-]*)", line):
                    py.add(m.group(1).lower().replace("-", "_"))
                    break
    return npm, py


def local_module_names(files: list[str]) -> set[str]:
    names: set[str] = set()
    for rel in files:
        parts = Path(rel).parts
        for i, part in enumerate(parts):
            names.add(Path(part).stem)
            if i > 3:
                break
    return names


def undeclared_import(line: str, rel: str, npm: set[str], py: set[str], local: set[str]) -> str | None:
    """Return the imported package name if it is not declared, builtin or local."""
    suffix = Path(rel).suffix.lower()
    if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        m = IMPORT_JS_RE.search(line)
        if not m:
            return None
        spec = m.group(1)
        if spec.startswith(("node:", "@/", "~/", "#", "virtual:", "bun:")):
            return None
        pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
        if pkg in npm or pkg in NODE_BUILTINS or pkg in local:
            return None
        if pkg.startswith("@") and pkg.split("/")[0] in {p.split("/")[0] for p in npm if p.startswith("@")}:
            return None  # same scope as a declared package (monorepo workspace)
        return pkg
    if suffix in {".py", ".pyw"}:
        m = IMPORT_PY_RE.search(line)
        if not m:
            return None
        mod = (m.group(1) or m.group(2) or "").lower()
        stdlib = getattr(sys, "stdlib_module_names", set())
        if not mod or mod in stdlib or mod in py or mod.replace("_", "-") in py or mod in local:
            return None
        if mod == "__future__":
            return None
        return mod
    return None


def mask(value: str) -> str:
    if len(value) <= 12:
        return "***" + value[-4:]
    return f"{value[:4]}...{value[-4:]}"


def safe_line(line: str) -> str:
    out = line.strip()
    for _, _, pattern in SECRET_PATTERNS:
        out = pattern.sub(lambda m: m.group(0).replace(m.group(0), mask(m.group(0))), out)
    return out[:300]


def collect_files(root: Path) -> tuple[bool, list[str]]:
    rc, out, _ = run(["git", "rev-parse", "--is-inside-work-tree"], root, timeout=5)
    is_git = rc == 0 and out.strip() == "true"
    if is_git:
        # --others --exclude-standard: vibe code thường có file chưa commit; vẫn phải scan.
        rc, out, _ = run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"], root, timeout=10
        )
        files = [line for line in out.splitlines() if line and not is_vendored(Path(line))]
        return True, sorted(files)
    files = []
    for p in root.rglob("*"):
        if p.is_file():
            rel = p.relative_to(root)
            if not is_vendored(rel):
                files.append(str(rel))
    return False, sorted(files)


def language_counts(files: Iterable[str]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for f in files:
        suffix = Path(f).suffix.lower()
        for lang, exts in LANG_EXTS.items():
            if suffix in exts:
                counts[lang] += 1
                break
    return dict(counts)


def read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


def collect_hotspots(root: Path, files: list[str], max_per_rule: int) -> dict[str, list[dict]]:
    compiled = {
        rule: [re.compile(p, re.IGNORECASE) for p in patterns]
        for rule, patterns in HOTSPOT_PATTERNS.items()
    }
    npm, py = declared_packages(root, files)
    local = local_module_names(files)
    findings: dict[str, list[dict]] = defaultdict(list)
    candidates = [
        rel for rel in files
        if is_text_candidate(root / rel) and is_hotspot_candidate(rel)
    ]
    candidates.sort(key=lambda rel: (KIND_PRIORITY.get(classify_file(rel), 9), rel))
    for rel in candidates:
        kind = classify_file(rel)
        lines = read_lines(root / rel)
        if not lines or len(lines) > 8000:
            continue
        for lineno, line in enumerate(lines, 1):
            if COMMENT_RE.match(line):
                continue
            for rule, patterns in compiled.items():
                if len(findings[rule]) >= max_per_rule:
                    continue
                if rule in KEYWORD_RULES and kind in {"config", "test"}:
                    continue
                if rule == "SLOPSQUATTING":
                    pkg = undeclared_import(line, rel, npm, py, local)
                    if pkg:
                        findings[rule].append({
                            "path": rel,
                            "line": lineno,
                            "pattern": "import not declared in any manifest",
                            "snippet": safe_line(line),
                            "package": pkg,
                        })
                    continue
                for pattern in patterns:
                    if pattern.search(line):
                        findings[rule].append({
                            "path": rel,
                            "line": lineno,
                            "pattern": pattern.pattern,
                            "snippet": safe_line(line),
                        })
                        break
    return {rule: items for rule, items in findings.items() if items}


def collect_secret_hits(root: Path, files: list[str], max_hits: int) -> list[dict]:
    hits: list[dict] = []
    for rel in files:
        path = root / rel
        if not is_text_candidate(path):
            continue
        for lineno, line in enumerate(read_lines(path), 1):
            for rule_id, name, pattern in SECRET_PATTERNS:
                if len(hits) >= max_hits:
                    return hits
                for m in pattern.finditer(line):
                    hits.append({
                        "rule_id": rule_id,
                        "type": name,
                        "path": rel,
                        "line": lineno,
                        "masked": mask(m.group(0)),
                        "snippet": safe_line(line),
                    })
    return hits


def collect_git_secret_signals(root: Path, is_git: bool) -> list[dict]:
    if not is_git:
        return []
    rc, out, err = run(
        ["git", "log", "--all", "--pretty=format:%h %ad %s", "--date=short", "--grep=secret\\|token\\|password\\|PAT\\|credential", "-i"],
        root,
        timeout=10,
    )
    signals = []
    if rc == 0:
        for line in out.splitlines()[:50]:
            signals.append({"kind": "commit-message", "summary": line})
    elif err:
        signals.append({"kind": "git-error", "summary": err[:300]})
    rc, out, _ = run(["git", "log", "--all", "--pretty=format:", "--name-only"], root, timeout=15)
    if rc == 0:
        names = sorted(set(x for x in out.splitlines() if x))
        for name in names:
            if re.search(r"(^|/)(\.env($|\.)|.*secret.*|.*credential.*|.*token.*|.*\.pem$|.*\.p12$|.*\.pfx$)", name, re.I):
                signals.append({"kind": "history-path", "path": name})
                if len(signals) >= 100:
                    break
    return signals


def collect_dependency_files(root: Path, files: list[str]) -> list[str]:
    return [f for f in files if Path(f).name in DEPENDENCY_FILES]


def audit_dependencies(root: Path, dep_files: list[str]) -> list[dict]:
    audits = []
    if "requirements.txt" in dep_files:
        if shutil.which("pip-audit"):
            rc, out, err = run(["pip-audit", "-r", "requirements.txt"], root, timeout=90)
            audits.append({
                "tool": "pip-audit",
                "rc": rc,
                "stdout": out[:8000],
                "stderr": err[:2000],
                "vulnerabilities": parse_pip_audit(out),
            })
        else:
            audits.append({"tool": "pip-audit", "status": "missing"})
    if "package-lock.json" in dep_files or "package.json" in dep_files:
        if shutil.which("npm"):
            rc, out, err = run(["npm", "audit", "--json"], root, timeout=90)
            audits.append({
                "tool": "npm audit",
                "rc": rc,
                "stdout": out[:12000],
                "stderr": err[:2000],
                "vulnerabilities": parse_npm_audit(out),
            })
        else:
            audits.append({"tool": "npm audit", "status": "missing"})
    if "pnpm-lock.yaml" in dep_files:
        if shutil.which("pnpm"):
            rc, out, err = run(["pnpm", "audit", "--json"], root, timeout=90)
            audits.append({
                "tool": "pnpm audit",
                "rc": rc,
                "stdout": out[:12000],
                "stderr": err[:2000],
                "vulnerabilities": parse_pnpm_audit(out),
            })
        else:
            audits.append({"tool": "pnpm audit", "status": "missing"})
    if "Cargo.lock" in dep_files:
        if shutil.which("cargo-audit") or shutil.which("cargo"):
            rc, out, err = run(["cargo", "audit", "--json"], root, timeout=120)
            audits.append({
                "tool": "cargo audit",
                "rc": rc,
                "stdout": out[:12000],
                "stderr": err[:2000],
                "vulnerabilities": parse_cargo_audit(out),
                "warnings": parse_cargo_audit_warnings(out),
            })
        else:
            audits.append({"tool": "cargo audit", "status": "missing"})
    return audits


def parse_pip_audit(output: str) -> list[dict]:
    vulns = []
    seen = set()
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("Found ", "Name ", "-----")):
            continue
        parts = stripped.split()
        if len(parts) < 4:
            continue
        name, version, advisory = parts[:3]
        fix_versions = " ".join(parts[3:])
        entry = {
            "package": name,
            "version": version,
            "advisory": advisory,
            "fix_versions": [v.strip(",") for v in fix_versions.split(",") if v.strip(",")],
            "source": "pip-audit",
        }
        key = (entry["package"], entry["version"], entry["advisory"], tuple(entry["fix_versions"]))
        if key in seen:
            continue
        seen.add(key)
        vulns.append(entry)
    return vulns


def parse_npm_audit(output: str) -> list[dict]:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    vulns = []
    for name, item in (data.get("vulnerabilities") or {}).items():
        via_items = item.get("via") or []
        advisories = []
        for via in via_items:
            if isinstance(via, dict):
                advisories.append(str(via.get("source") or via.get("url") or via.get("title") or "unknown"))
            elif isinstance(via, str):
                advisories.append(via)
        vulns.append({
            "package": name,
            "version": item.get("range") or "",
            "severity": item.get("severity"),
            "advisories": advisories,
            "fix_available": item.get("fixAvailable"),
            "source": "npm audit",
        })
    return vulns


def parse_pnpm_audit(output: str) -> list[dict]:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    vulns = []
    advisories = data.get("advisories") or {}
    for advisory_id, item in advisories.items():
        vulns.append({
            "package": item.get("module_name"),
            "version": item.get("vulnerable_versions") or "",
            "severity": item.get("severity"),
            "advisory": str(item.get("cves") or advisory_id),
            "fix_versions": [item["patched_versions"]] if item.get("patched_versions") else [],
            "source": "pnpm audit",
        })
    return vulns


def parse_cargo_audit(output: str) -> list[dict]:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    vulns = []
    entries = ((data.get("vulnerabilities") or {}).get("list") or [])
    for item in entries:
        advisory = item.get("advisory") or {}
        package = item.get("package") or {}
        versions = item.get("versions") or {}
        vulns.append({
            "package": package.get("name") or advisory.get("package"),
            "version": str(package.get("version") or ""),
            "severity": advisory.get("cvss"),
            "advisory": advisory.get("id"),
            "aliases": advisory.get("aliases") or [],
            "title": advisory.get("title"),
            "url": advisory.get("url"),
            "fix_versions": versions.get("patched") or [],
            "source": "cargo audit",
        })
    return vulns


def parse_cargo_audit_warnings(output: str) -> list[dict]:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []
    warnings = []
    for kind, items in (data.get("warnings") or {}).items():
        for item in items or []:
            advisory = item.get("advisory") or {}
            package = item.get("package") or {}
            warnings.append({
                "kind": kind,
                "package": package.get("name") or advisory.get("package"),
                "version": str(package.get("version") or ""),
                "advisory": advisory.get("id"),
                "title": advisory.get("title"),
                "url": advisory.get("url"),
                "source": "cargo audit",
            })
    return warnings


def dependency_audit_gaps(dep_files: list[str], audits: list[dict]) -> list[str]:
    gaps = []
    if "Cargo.toml" in dep_files and "Cargo.lock" not in dep_files:
        gaps.append("Cargo.toml present but Cargo.lock missing; cargo audit needs a lockfile for deterministic Rust advisory scan.")
    for audit in audits:
        tool = audit.get("tool") or "dependency audit"
        status = audit.get("status")
        if status == "missing":
            gaps.append(f"{tool} missing; install the tool to scan matching dependency files.")
            continue
        rc = audit.get("rc")
        stdout = audit.get("stdout") or ""
        stderr = audit.get("stderr") or ""
        has_vulns = bool(audit.get("vulnerabilities"))
        if rc not in (None, 0) and not has_vulns:
            detail = (stderr or stdout).strip().splitlines()
            suffix = f": {detail[0][:240]}" if detail else ""
            gaps.append(f"{tool} failed with rc={rc}{suffix}")
    return gaps


def docker_exposures(root: Path, files: list[str]) -> list[dict]:
    exposures = []
    for rel in files:
        if not (Path(rel).name.startswith("docker-compose") and Path(rel).suffix in {".yml", ".yaml"}):
            continue
        for lineno, line in enumerate(read_lines(root / rel), 1):
            if re.search(r"['\"]?\d+:\d+['\"]?", line) and "127.0.0.1:" not in line:
                exposures.append({"path": rel, "line": lineno, "snippet": line.strip()})
    return exposures


def tool_availability() -> dict[str, bool]:
    return {
        "git": shutil.which("git") is not None,
        "pip-audit": shutil.which("pip-audit") is not None,
        "npm": shutil.which("npm") is not None,
        "pnpm": shutil.which("pnpm") is not None,
        "cargo-audit": (shutil.which("cargo-audit") is not None or shutil.which("cargo") is not None and "audit" in cargo_subcommands()),
    }


def cargo_subcommands() -> str:
    if not shutil.which("cargo"):
        return ""
    rc, out, _err = run(["cargo", "--list"], Path.cwd(), timeout=15)
    if rc != 0:
        return ""
    return out


def evidence_fingerprint(evidence: dict) -> str:
    stable = {
        "schema": evidence.get("schema"),
        "root": evidence.get("root"),
        "is_git_repo": evidence.get("is_git_repo"),
        "file_count": evidence.get("file_count"),
        "file_kind_counts": evidence.get("file_kind_counts"),
        "hotspot_file_count": evidence.get("hotspot_file_count"),
        "language_counts": evidence.get("language_counts"),
        "stack": evidence.get("stack"),
        "rule_selection": evidence.get("rule_selection"),
        "dependency_files": evidence.get("dependency_files"),
        "secret_hits_masked": evidence.get("secret_hits_masked"),
        "git_secret_signals": evidence.get("git_secret_signals"),
        "docker_exposures": evidence.get("docker_exposures"),
        "agent_trust_signals": evidence.get("agent_trust_signals"),
        "hotspots_by_rule": evidence.get("hotspots_by_rule"),
        "certain_findings": evidence.get("certain_findings"),
        "suspect_findings": evidence.get("suspect_findings"),
        "dependency_audits": evidence.get("dependency_audits"),
        "dependency_vulnerabilities": evidence.get("dependency_vulnerabilities"),
        "dependency_warnings": evidence.get("dependency_warnings"),
        "audit_gaps": evidence.get("audit_gaps"),
        "sast_findings": evidence.get("sast_findings"),
        "sast_gaps": evidence.get("sast_gaps"),
        "tool_gaps": evidence.get("tool_gaps"),
    }
    payload = json.dumps(stable, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _load_sibling(name: str):
    """Import thanhtra.core.<name>, working both as a package and standalone."""
    import importlib

    try:
        return importlib.import_module(f"thanhtra.core.{name}")
    except ImportError:  # prescan.py loaded as a lone module (skill wrapper)
        import importlib.util
        import sys as _sys

        mod_name = f"thanhtra_core_{name}"
        if mod_name in _sys.modules:
            return _sys.modules[mod_name]
        spec = importlib.util.spec_from_file_location(
            mod_name, Path(__file__).with_name(f"{name}.py")
        )
        module = importlib.util.module_from_spec(spec)
        _sys.modules[mod_name] = module
        spec.loader.exec_module(module)
        return module


def _load_trust_collector():
    """Import the trust detector, working both as a package and standalone."""
    return _load_sibling("trust").collect_agent_trust_signals


def attack_surface(root: Path, files: list[str]) -> dict:
    try:
        return _load_sibling("vibe_rules").attack_surface(root, files)
    except Exception as exc:  # report page is best-effort; never fail the scan for it
        return {"error": f"attack surface not computed: {exc.__class__.__name__}"}


def scan_scope(root: Path, is_git: bool) -> dict:
    scope = {"folder": root.name, "is_git": is_git, "commit": None, "branch": None, "dirty_files": None}
    if is_git:
        rc, out, _ = run(["git", "rev-parse", "HEAD"], root, timeout=5)
        scope["commit"] = out.strip() if rc == 0 else None
        rc, out, _ = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], root, timeout=5)
        scope["branch"] = out.strip() if rc == 0 else None
        rc, out, _ = run(["git", "status", "--porcelain"], root, timeout=10)
        scope["dirty_files"] = len([l for l in out.splitlines() if l.strip()]) if rc == 0 else None
    scope["tools"] = _load_sibling("external").tool_versions()
    return scope


def build_evidence(
    root: Path,
    *,
    max_per_rule: int = 80,
    max_secrets: int = 100,
    no_audit: bool = False,
    semgrep: bool = False,
    semgrep_config: str | None = None,
    sast_sarif: list[str] | None = None,
    max_sast: int = 200,
    gitleaks: bool = True,
) -> dict:
    root = root.resolve()
    collect_agent_trust_signals = _load_trust_collector()
    sast_findings: list[dict] = []
    sast_gaps: list[str] = []
    if semgrep or sast_sarif:
        from thanhtra.core.sast import cap_findings, ingest_sarif_files, run_semgrep
        if semgrep:
            found, gaps = run_semgrep(root, config=semgrep_config)
            sast_findings += found
            sast_gaps += gaps
        if sast_sarif:
            found, gaps = ingest_sarif_files([Path(p) for p in sast_sarif], root)
            sast_findings += found
            sast_gaps += gaps
        sast_findings, cap_gaps = cap_findings(sast_findings, max_sast)
        sast_gaps += cap_gaps
    is_git, files = collect_files(root)
    stack_mod = _load_sibling("stack")
    stack = stack_mod.detect_stack(root, files)
    rule_selection = stack_mod.select_rules(stack)
    dep_files = collect_dependency_files(root, files)
    hotspot_files = [f for f in files if is_hotspot_candidate(f)]
    tool_gaps: list[str] = []
    osv_ran = False
    osv_vulns: list[dict] = []
    if no_audit:
        tool_gaps.append("Dependency check skipped (--no-audit): published CVEs in dependencies were not checked.")
    else:
        external = _load_sibling("external")
        osv_vulns, osv_gaps, osv_ran = external.run_osv(root)
        tool_gaps += osv_gaps
    if osv_ran:
        dependency_audits = [{"tool": "osv-scanner", "rc": 0, "vulnerabilities": osv_vulns}]
    else:
        dependency_audits = [] if no_audit else audit_dependencies(root, dep_files)
    dependency_vulnerabilities = [
        vuln
        for audit in dependency_audits
        for vuln in audit.get("vulnerabilities", [])
    ]
    dependency_warnings = [
        warning
        for audit in dependency_audits
        for warning in audit.get("warnings", [])
    ]
    audit_gaps = [] if no_audit else dependency_audit_gaps(dep_files, dependency_audits)
    evidence = {
        "schema": "thanhtra-pre-scan/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "is_git_repo": is_git,
        "tool_availability": tool_availability(),
        "file_count": len(files),
        "file_kind_counts": file_kind_counts(files),
        "hotspot_file_count": len(hotspot_files),
        "language_counts": language_counts(files),
        "stack": stack,
        "rule_selection": rule_selection,
        "dependency_files": dep_files,
        "secret_hits_masked": collect_secret_hits(root, files, max_secrets),
        "git_secret_signals": collect_git_secret_signals(root, is_git),
        "docker_exposures": docker_exposures(root, files),
        "agent_trust_signals": collect_agent_trust_signals(root, files),
        "hotspots_by_rule": collect_hotspots(root, files, max_per_rule),
        "certain_findings": [],
        "suspect_findings": [],
        "dependency_audits": dependency_audits,
        "dependency_vulnerabilities": dependency_vulnerabilities,
        "dependency_warnings": dependency_warnings,
        "audit_gaps": audit_gaps,
        "sast_findings": sast_findings,
        "sast_gaps": sast_gaps,
    }
    vibe = _load_sibling("vibe")
    checked = vibe.run_checks(
        root, files, rule_selection,
        {"agent_trust_signals": evidence["agent_trust_signals"]},
    )
    if gitleaks:
        leaks, leak_gaps = _load_sibling("external").run_gitleaks(root, is_git)
        own = {(f["path"], f["line"]) for f in checked if f["rule_id"] == "HARDCODED-SECRET"}
        checked += [f for f in leaks if (f["path"], f["line"]) not in own]
        tool_gaps += leak_gaps
    else:
        tool_gaps.append("gitleaks skipped (--no-gitleaks): secrets in git history were not checked.")
    certain, suspect = vibe.split_tiers(checked)
    evidence["certain_findings"] = certain
    evidence["suspect_findings"] = suspect
    evidence["tiers"] = vibe.tier_summary(certain, evidence["hotspots_by_rule"], suspect)
    evidence["tool_gaps"] = tool_gaps
    evidence["attack_surface"] = attack_surface(root, files)
    evidence["scope"] = scan_scope(root, is_git)
    evidence["fingerprint_sha256"] = evidence_fingerprint(evidence)
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".", help="repo/folder root to scan")
    parser.add_argument("--output", help="write JSON evidence to this path instead of stdout")
    parser.add_argument("--max-per-rule", type=int, default=80)
    parser.add_argument("--max-secrets", type=int, default=100)
    parser.add_argument("--no-audit", action="store_true", help="skip dependency audit commands")
    parser.add_argument("--semgrep", action="store_true", help="run semgrep as SAST backend if installed")
    parser.add_argument("--semgrep-config", default=os.environ.get("THANHTRA_SEMGREP_CONFIG"))
    parser.add_argument("--sast-sarif", action="append", help="ingest an existing SARIF file (repeatable)")
    parser.add_argument("--max-sast", type=int, default=200)
    parser.add_argument("--no-gitleaks", action="store_true", help="skip the gitleaks secret scan")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    evidence = build_evidence(
        root,
        max_per_rule=args.max_per_rule,
        max_secrets=args.max_secrets,
        no_audit=args.no_audit,
        semgrep=args.semgrep,
        semgrep_config=args.semgrep_config,
        sast_sarif=args.sast_sarif,
        max_sast=args.max_sast,
        gitleaks=not args.no_gitleaks,
    )
    output = json.dumps(evidence, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        output_path = Path(args.output)
        if not output_path.is_absolute():
            output_path = root / output_path
        output_path.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
