"""Stack detection and stack-based rule selection for the `vibe-app` profile.

Thanh Tra's wave-1 profile runs a small set of rules that catch what actually
gets AI-built apps hacked. A rule only runs when the repo's stack can have the
bug (no Supabase → no SUPABASE-RLS check), so the report never pads itself with
checks that could not apply. Detection is deterministic: dependency manifests
and marker files, never file contents beyond `package.json` / Python manifests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

# npm dependency name → stack tag
NPM_STACKS = {
    "next": "nextjs",
    "vite": "vite",
    "react-scripts": "create-react-app",
    "expo": "expo",
    "@supabase/supabase-js": "supabase",
    "@supabase/ssr": "supabase",
    "@supabase/auth-helpers-nextjs": "supabase",
    "firebase": "firebase",
    "firebase-admin": "firebase",
    "@modelcontextprotocol/sdk": "mcp",
    "express": "express",
    "hono": "hono",
    "fastify": "fastify",
    "@prisma/client": "prisma",
    "openai": "llm-sdk",
    "@anthropic-ai/sdk": "llm-sdk",
    "ai": "llm-sdk",
}

# Python distribution name (lowercased) → stack tag
PY_STACKS = {
    "fastapi": "fastapi",
    "django": "django",
    "flask": "flask",
    "supabase": "supabase",
    "firebase-admin": "firebase",
    "mcp": "mcp",
    "openai": "llm-sdk",
    "anthropic": "llm-sdk",
}

# Cargo crate → stack tag
CARGO_STACKS = {"axum": "axum", "actix-web": "actix-web", "rocket": "rocket", "warp": "warp"}

AGENT_CONFIG_RE = re.compile(
    r"(^|/)(\.claude/|\.cursor/|\.codex/|\.windsurf/|\.vscode/tasks\.json$|\.mcp\.json$|"
    r"AGENTS\.md$|CLAUDE\.md$|GEMINI\.md$|\.cursorrules$|\.windsurfrules$|\.clinerules$|"
    r"\.github/copilot-instructions\.md$)"
)

LOCKFILES = {
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
    "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock",
    "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock",
}

CLIENT_BUNDLERS = {"nextjs", "vite", "create-react-app", "expo"}
HTTP_FRAMEWORKS = {"nextjs", "express", "hono", "fastify", "fastapi", "django", "flask",
                   "axum", "actix-web", "rocket", "warp"}

# Wave-1 rules. Order = report order.
WAVE1_RULES = [
    "CLIENT-EXPOSED-SECRET",
    "SUPABASE-RLS",
    "ROUTE-MISSING-AUTH",
    "IDOR",
    "AGENT-CONFIG-BACKDOOR",
    "HARDCODED-SECRET",
]


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _py_requirements(path: Path) -> set[str]:
    names: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return names
    for line in text.splitlines():
        m = re.match(r"\s*['\"]?([A-Za-z0-9_.\-]+)", line)
        if m and not line.strip().startswith(("#", "[", "-")):
            names.add(m.group(1).lower())
    return names


def detect_stack(root: Path, files: list[str]) -> dict:
    """Return {"detected": [tags], "evidence": {tag: [up to 3 paths]}}."""
    evidence: dict[str, list[str]] = {}

    def add(tag: str, why: str) -> None:
        paths = evidence.setdefault(tag, [])
        if why not in paths and len(paths) < 3:
            paths.append(why)

    for rel in files:
        path = Path(rel)
        name = path.name
        if name == "package.json":
            data = _read_json(root / rel)
            deps = {}
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                if isinstance(data.get(key), dict):
                    deps.update(data[key])
            for dep in deps:
                tag = NPM_STACKS.get(dep)
                if tag:
                    add(tag, f"{rel}: {dep}")
        elif name in {"requirements.txt", "pyproject.toml", "Pipfile"}:
            for dep in _py_requirements(root / rel):
                tag = PY_STACKS.get(dep)
                if tag:
                    add(tag, f"{rel}: {dep}")
        elif name == "Cargo.toml":
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
            for crate, tag in CARGO_STACKS.items():
                if re.search(rf"(?m)^\s*{re.escape(crate)}\s*=", text):
                    add(tag, f"{rel}: {crate}")
        if name.startswith("next.config."):
            add("nextjs", rel)
        if re.match(r"vite\.config\.", name):
            add("vite", rel)
        if rel.startswith("supabase/") or "/supabase/" in rel:
            if name == "config.toml" or "/migrations/" in f"/{rel}":
                add("supabase", rel)
        if name in {"firebase.json", "firestore.rules", "storage.rules", "database.rules.json"}:
            add("firebase", rel)
        if name == ".mcp.json":
            add("mcp", rel)
        if AGENT_CONFIG_RE.search(rel):
            add("agent-config", rel)
        if name in LOCKFILES:
            add("lockfile", rel)
        if name == "schema.prisma":
            add("prisma", rel)

    return {"detected": sorted(evidence), "evidence": evidence}


def select_rules(stack: dict) -> list[dict]:
    """Decide which wave-1 rules run for this stack, with a human reason."""
    tags = set(stack.get("detected") or [])
    out = []

    def pick(rule_id: str, run: bool, why_run: str, why_skip: str) -> None:
        out.append({"rule_id": rule_id, "run": run, "reason": why_run if run else why_skip})

    bundlers = sorted(tags & CLIENT_BUNDLERS)
    pick("CLIENT-EXPOSED-SECRET", bool(bundlers),
         f"client bundler present: {', '.join(bundlers)}",
         "no client bundler (Next.js / Vite / CRA / Expo) detected")
    pick("SUPABASE-RLS", "supabase" in tags,
         "Supabase detected", "no Supabase client or supabase/ folder")
    pick("ROUTE-MISSING-AUTH", "nextjs" in tags,
         "Next.js route handlers / Server Actions present",
         "deterministic check covers Next.js only in wave 1")
    web = sorted(tags & HTTP_FRAMEWORKS)
    pick("IDOR", bool(web),
         f"HTTP framework present: {', '.join(web)}", "no HTTP framework detected")
    pick("AGENT-CONFIG-BACKDOOR", True,
         "always runs: agent/MCP config can be planted in any repo", "")
    pick("HARDCODED-SECRET", True, "always runs (gitleaks when installed)", "")
    # Not a wave-1 rule: the borrowed dependency check, reported under the
    # existing OUTDATED-DEPENDENCY ID.
    pick("OUTDATED-DEPENDENCY", "lockfile" in tags,
         "lockfile present (osv-scanner, else npm/pnpm/pip audit)",
         "no lockfile: dependency versions cannot be checked deterministically")
    return out
