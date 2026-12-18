"""Wave-1 deterministic checkers (registered into vibe.CHECKERS on import).

Rule files: skills/thanhtra/rules/generic/25-28 and 04 (IDOR).

Each checker must be precise: a result in the CERTAIN tier claims definite
evidence. When a pattern is only a hint, emit tier "suspect" (appendix, not
counted) instead of guessing. Secret values are always masked.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from thanhtra.core.vibe import finding, is_app_path, line_of, read_text, register

JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")


def suspect(f: dict) -> dict:
    f["tier"] = "suspect"
    return f


def mask(value: str) -> str:
    if len(value) <= 12:
        return "***" + value[-4:]
    return f"{value[:4]}...{value[-4:]}"


def _strip_js_comments(text: str) -> str:
    """Blank out // and /* */ comments, keeping offsets (so line numbers hold)."""
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    return re.sub(r"(?m)(^|[^:\"'`\\])//[^\n]*", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)


# --------------------------------------------------------------------------
# 25 CLIENT-EXPOSED-SECRET
# --------------------------------------------------------------------------

PUBLIC_PREFIX = r"(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_"
# Names that are secret by meaning. Deliberately NOT: API_KEY / TOKEN alone
# (Firebase web API key, Mapbox token, Supabase anon key are public by design).
SECRET_NAME = (
    r"[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE_KEY|PRIVATE|PASSWORD|PASSWD|"
    r"OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|DEEPSEEK|MISTRAL|REPLICATE|ELEVENLABS|"
    r"STRIPE_SK|SK_LIVE|DATABASE_URL|DB_URL|DB_PASS|POSTGRES_URL|MONGODB_URI|"
    r"RESEND|SENDGRID|TWILIO_AUTH|ADMIN_KEY|WEBHOOK_SECRET)[A-Z0-9_]*"
)
PUBLIC_SECRET_RE = re.compile(rf"\b({PUBLIC_PREFIX}{SECRET_NAME})\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}\b")
LLM_IMPORT_RE = re.compile(
    r"""(?:from\s+|require\s*\(\s*)["'](openai|@anthropic-ai/sdk|@google/generative-ai|groq-sdk)["']"""
)
BROWSER_FLAG_RE = re.compile(r"dangerouslyAllowBrowser\s*:\s*true")
USE_CLIENT_RE = re.compile(r"""^\s*["']use client["']""", re.M)


def _jwt_role(segment: str) -> str | None:
    try:
        pad = "=" * (-len(segment) % 4)
        payload = json.loads(base64.urlsafe_b64decode(segment + pad))
    except (ValueError, json.JSONDecodeError):
        return None
    return payload.get("role") if isinstance(payload, dict) else None


def _is_client_file(rel: str, text: str) -> bool:
    if USE_CLIENT_RE.search(text):
        return True
    if rel.startswith("public/") or "/public/" in rel:
        return True
    if re.search(r"(^|/)(api|server|actions?|supabase/functions)(/|$)|(^|/)route\.[jt]s$|\.server\.[jt]sx?$", rel):
        return False
    # Vite / CRA / Expo: everything under src/ is bundled for the client
    return bool(re.match(r"(src|app|components|pages|lib|hooks)/", rel)) and rel.endswith((".tsx", ".jsx"))


@register("CLIENT-EXPOSED-SECRET")
def check_client_secret(root: Path, files: list[str], ctx: dict) -> list[dict]:
    out: list[dict] = []
    # var -> (rel, line, snippet, client_reachable); one finding per variable,
    # preferring a client-reachable reference over a definition.
    seen_vars: dict[str, tuple[str, int, str, bool]] = {}
    fix_var = ("Rename it without the public prefix and read it only in server code (route handler, Server Action, "
               "edge function). Rotate the key: assume it has already been copied from the deployed JS.")
    for rel in files:
        name = Path(rel).name
        is_env = name.startswith(".env")
        if not (is_env or rel.endswith(JS_SUFFIXES)):
            continue
        if not is_app_path(rel):
            continue
        text = read_text(root / rel)
        if not text:
            continue
        lines = text.splitlines()
        client_file = (not is_env) and _is_client_file(rel, text)
        for m in PUBLIC_SECRET_RE.finditer(text):
            var = m.group(1)
            ln = line_of(text, m.start())
            snippet = f"{var}=<value hidden>" if is_env else lines[ln - 1].strip()[:200]
            prev = seen_vars.get(var)
            if prev is None or (client_file and not prev[3]):
                seen_vars[var] = (rel, ln, snippet, client_file)
        for m in JWT_RE.finditer(text):
            if _jwt_role(m.group(1)) != "service_role":
                continue
            ln = line_of(text, m.start())
            line_text = lines[ln - 1] if ln - 1 < len(lines) else ""
            client = client_file or (is_env and PUBLIC_SECRET_RE.search(line_text) is not None) or \
                bool(re.search(PUBLIC_PREFIX, line_text))
            if client:
                out.append(finding(
                    "CLIENT-EXPOSED-SECRET", "CRITICAL", rel, ln,
                    "Supabase service_role key in client-reachable code: it bypasses every RLS policy",
                    f"JWT {mask(m.group(0))} decodes to role=service_role",
                    "Remove it from the client, use the anon key + RLS there, keep service_role only in server code, "
                    "and rotate the key in the Supabase dashboard.",
                ))
            else:
                out.append(finding(
                    "HARDCODED-SECRET", "CRITICAL", rel, ln,
                    "Supabase service_role key committed to the repository",
                    f"JWT {mask(m.group(0))} decodes to role=service_role",
                    "Move it to a server-side environment variable and rotate it in the Supabase dashboard.",
                ))
        if rel.endswith(JS_SUFFIXES):
            for m in BROWSER_FLAG_RE.finditer(text):
                out.append(finding(
                    "CLIENT-EXPOSED-SECRET", "CRITICAL", rel, line_of(text, m.start()),
                    "LLM SDK configured to run in the browser (`dangerouslyAllowBrowser: true`): the API key ships to every visitor",
                    m.group(0),
                    "Call the LLM from a server route and keep the key server-side; add per-user rate limits.",
                ))
            if USE_CLIENT_RE.search(text):
                m = LLM_IMPORT_RE.search(text)
                if m:
                    out.append(finding(
                        "CLIENT-EXPOSED-SECRET", "HIGH", rel, line_of(text, m.start()),
                        f"`{m.group(1)}` imported in a 'use client' component: the LLM call (and its key) runs in the browser",
                        m.group(0),
                        "Move the call to a route handler or Server Action; the client only calls your endpoint.",
                    ))
    for var, (rel, ln, snippet, client) in sorted(seen_vars.items()):
        out.append(finding(
            "CLIENT-EXPOSED-SECRET", "CRITICAL" if client else "HIGH", rel, ln,
            f"Secret-named variable `{var}` has a public prefix" + (
                ", and client code reads it: the value is inlined into the JS every visitor downloads" if client else
                ": the bundler inlines it into browser JS as soon as any client code reads it"),
            snippet, fix_var,
        ))
    return out


# --------------------------------------------------------------------------
# 26 SUPABASE-RLS
# --------------------------------------------------------------------------

IDENT = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
QNAME = rf"(?:{IDENT}\s*\.\s*)?{IDENT}"
CREATE_TABLE_RE = re.compile(
    rf"\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({QNAME})", re.I)
ENABLE_RLS_RE = re.compile(
    rf"\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?({QNAME})\s+enable\s+row\s+level\s+security", re.I)
DISABLE_RLS_RE = re.compile(
    rf"\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?({QNAME})\s+disable\s+row\s+level\s+security", re.I)
POLICY_RE = re.compile(
    rf"\bcreate\s+policy\s+(?:\"[^\"]*\"|{IDENT})\s+on\s+({QNAME})(.*?)(?=;|\Z)", re.I | re.S)
VIEW_RE = re.compile(
    rf"\bcreate\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?({QNAME})([^;]*?)\bas\b", re.I | re.S)
PRIVATE_SCHEMAS = {"auth", "storage", "private", "extensions", "graphql", "realtime",
                   "supabase_functions", "vault", "pgsodium", "net", "cron", "internal"}


def _norm_table(qname: str) -> tuple[str, str]:
    parts = [p.strip().strip('"').lower() for p in qname.split(".")]
    if len(parts) == 2:
        return parts[0], parts[1]
    return "public", parts[0]


def _sql_files(files: list[str]) -> list[str]:
    out = []
    for rel in files:
        if not rel.endswith(".sql") or not is_app_path(rel):
            continue
        if "supabase/" in rel or "/migrations/" in f"/{rel}" or rel.startswith("migrations/"):
            out.append(rel)
    return sorted(out)


def _strip_sql_comments(text: str) -> str:
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    return re.sub(r"--[^\n]*", blank, text)


@register("SUPABASE-RLS")
def check_supabase_rls(root: Path, files: list[str], ctx: dict) -> list[dict]:
    sql_files = _sql_files(files)
    texts = {rel: _strip_sql_comments(read_text(root / rel)) for rel in sql_files}
    created: dict[tuple[str, str], tuple[str, int]] = {}
    enabled: set[tuple[str, str]] = set()
    out: list[dict] = []
    for rel, text in texts.items():
        for m in CREATE_TABLE_RE.finditer(text):
            key = _norm_table(m.group(1))
            created.setdefault(key, (rel, line_of(text, m.start())))
        for m in ENABLE_RLS_RE.finditer(text):
            enabled.add(_norm_table(m.group(1)))
        for m in DISABLE_RLS_RE.finditer(text):
            schema, table = _norm_table(m.group(1))
            if schema not in PRIVATE_SCHEMAS:
                out.append(finding(
                    "SUPABASE-RLS", "CRITICAL", rel, line_of(text, m.start()),
                    f"Row Level Security switched OFF on `{schema}.{table}`: anyone with the public anon key can read and write every row",
                    m.group(0).strip(),
                    f"Remove this statement, run `alter table {schema}.{table} enable row level security;`, "
                    "then add policies scoped to `auth.uid()`.",
                ))
        for m in POLICY_RE.finditer(text):
            schema, table = _norm_table(m.group(1))
            body = m.group(2)
            line = line_of(text, m.start())
            snippet = re.sub(r"\s+", " ", m.group(0))[:220]
            cmd_m = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", body, re.I)
            cmd = (cmd_m.group(1) if cmd_m else "all").lower()
            to_m = re.search(r"\bto\s+([a-z_,\s]+?)(?=\busing\b|\bwith\b|$)", body, re.I | re.S)
            roles = {r.strip().lower() for r in to_m.group(1).split(",")} if to_m else {"public"}
            open_to_anon = bool(roles & {"public", "anon"})
            if re.search(r"auth\s*\.\s*uid\s*\(\s*\)\s+is\s+null\s+or\b", body, re.I):
                out.append(finding(
                    "SUPABASE-RLS", "CRITICAL", rel, line,
                    f"Policy on `{schema}.{table}` lets every logged-out request through (`auth.uid() is null or …`)",
                    snippet,
                    "Drop the `auth.uid() is null or` branch; add `to authenticated` and compare `auth.uid()` to the owner column.",
                ))
                continue
            always_true = re.search(r"\b(using|with\s+check)\s*\(\s*true\s*\)", body, re.I)
            if always_true and open_to_anon and cmd in {"all", "insert", "update", "delete"}:
                out.append(finding(
                    "SUPABASE-RLS", "CRITICAL", rel, line,
                    f"Policy lets anyone (role {', '.join(sorted(roles))}) {cmd.upper()} any row of `{schema}.{table}` (`{always_true.group(0)}`)",
                    snippet,
                    "Restrict to `to authenticated` and replace `true` with an ownership check such as "
                    "`(select auth.uid()) = user_id`.",
                ))
            elif always_true and open_to_anon and cmd == "select":
                out.append(suspect(finding(
                    "SUPABASE-RLS", "MEDIUM", rel, line,
                    f"`{schema}.{table}` is readable by anyone (`using (true)`): fine for public content, a leak for anything else",
                    snippet,
                    "Confirm the table holds only public data; otherwise scope the policy to the owner.",
                )))
        for m in VIEW_RE.finditer(text):
            schema, view = _norm_table(m.group(1))
            if schema in PRIVATE_SCHEMAS or re.search(r"security_invoker\s*=\s*(true|on)", m.group(2), re.I):
                continue
            out.append(finding(
                "SUPABASE-RLS", "HIGH", rel, line_of(text, m.start()),
                f"View `{schema}.{view}` runs with its owner's rights, so it bypasses the RLS of the tables it reads",
                re.sub(r"\s+", " ", m.group(0))[:200],
                f"Recreate it `with (security_invoker = true)` (Postgres 15+), or move it to a non-exposed schema.",
            ))
    for key, (rel, line) in sorted(created.items()):
        schema, table = key
        if schema in PRIVATE_SCHEMAS or key in enabled:
            continue
        out.append(finding(
            "SUPABASE-RLS", "CRITICAL", rel, line,
            f"Table `{schema}.{table}` is created without `enable row level security` in any migration",
            f"create table {schema}.{table} … (no matching `alter table … enable row level security`)",
            f"Add `alter table {schema}.{table} enable row level security;` and policies scoped to `auth.uid()`. "
            "Without RLS, the public anon key reads and writes the whole table.",
        ))
    return out


# --------------------------------------------------------------------------
# 27 ROUTE-MISSING-AUTH  and  04 IDOR (Next.js)
# --------------------------------------------------------------------------

ROUTE_FILE_RE = re.compile(r"(^|/)app/(.*/)?route\.[cm]?[jt]s$|(^|/)pages/api/.+\.[cm]?[jt]s$")
PUBLIC_ROUTE_RE = re.compile(
    r"(webhooks?|cron|health|healthz|status|ping|og|opengraph|sitemap|robots|manifest|"
    r"auth|login|logout|signin|sign-in|signup|sign-up|register|forgot|reset|verify|callback|"
    r"oauth|public|unsubscribe|track|analytics|feed|rss|ipn|notify|notifications|"
    r"waitlist|newsletter|subscribe|contact)",
    re.I,
)
WRITE_METHOD_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b|export\s+const\s+(POST|PUT|PATCH|DELETE)\s*=")
GET_METHOD_RE = re.compile(r"export\s+(?:async\s+)?function\s+GET\b|export\s+const\s+GET\s*=")
DB_ACCESS_RE = re.compile(
    r"\bprisma\.\w+\.(create|update|upsert|delete|deleteMany|updateMany|createMany|findUnique|findFirst|findMany)\b"
    r"|\.from\(\s*['\"][\w.]+['\"]\s*\)\s*\.\s*(insert|update|upsert|delete|select)\b"
    r"|\bdb\.(insert|update|delete|select|query|execute)\b|\bsql`|\.collection\(|\bknex\(|\bdrizzle\b"
)
WRITE_DB_RE = re.compile(
    r"\bprisma\.\w+\.(create|update|upsert|delete|deleteMany|updateMany|createMany)\b"
    r"|\.(insert|update|upsert|delete)\s*\(|\bdb\.(insert|update|delete|execute)\b"
)
AUTH_CALL_RE = re.compile(
    r"\b(auth|getServerSession|getSession|getUser|currentUser|getCurrentUser|getAuthUser|requireAuth|"
    r"requireUser|requireAdmin|requireSession|requireRole|verifyToken|verifyJwt|jwtVerify|jwt\.verify|"
    r"withAuth|getToken|validateRequest|ensureAuth|checkAuth|isAuthenticated|authenticate|"
    r"getUserFromRequest|verifySession|getAuth|clerkClient|protect|getKindeServerSession|"
    r"verifyIdToken|verifyApiKey|verifySignature|constructEvent|timingSafeEqual)\s*\("
    r"|\bauth\s*\.\s*(getUser|getSession)\s*\(|\bsupabase\.auth\.getUser\b"
)
USE_SERVER_RE = re.compile(r"""^\s*["']use server["']""", re.M)
OWNER_TOKENS_RE = re.compile(
    r"\b(user_?id|userId|owner_?id|ownerId|author_?id|authorId|created_?by|createdBy|account_?id|accountId|"
    r"profile_?id|profileId|tenant_?id|tenantId|org_?id|orgId|auth\.uid|session\.user|user\.id|currentUser|me\.id)\b"
)


def _auth_helpers(root: Path, files: list[str]) -> set[str]:
    """Names of functions exported from the repo's own auth/session modules."""
    names: set[str] = set()
    for rel in files:
        if not rel.endswith(JS_SUFFIXES) or not is_app_path(rel) or ROUTE_FILE_RE.search(rel):
            continue
        if not re.search(r"(auth|session|guard|permission|access|jwt|clerk|supabase/server)", rel, re.I):
            continue
        text = read_text(root / rel)
        for m in re.finditer(r"export\s+(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*(?:async\s*)?\(", text):
            names.add(m.group(1) or m.group(2))
    # Only getters/guards count as an auth check, not every export of an auth module.
    return {n for n in names if n and re.match(
        r"^(get|require|verify|ensure|assert|check|validate|with|protect|authenticate|authorize|current|read)"
        r"\w*(User|Session|Auth|Admin|Owner|Account|Token|Member|Role|Login|Caller|Me)\w*$", n)}


def _has_auth(text: str, helpers: set[str]) -> bool:
    if AUTH_CALL_RE.search(text):
        return True
    for name in helpers:
        if re.search(rf"\b{re.escape(name)}\s*\(", text):
            return True
    return False


def _middleware_note(root: Path, files: list[str]) -> str:
    for rel in files:
        if re.search(r"(^|/)(src/)?(middleware|proxy)\.[jt]s$", rel):
            return f" `{rel}` exists, but Next.js treats middleware as an optimisation, not an auth boundary " \
                   "(Dec 2026: middleware bypasses are no longer security bugs) — each handler must check auth itself."
    return ""


def _routes(root: Path, files: list[str]):
    for rel in files:
        if not rel.endswith(JS_SUFFIXES) or not is_app_path(rel):
            continue
        is_route = bool(ROUTE_FILE_RE.search(rel))
        text = read_text(root / rel)
        if not text:
            continue
        is_action = not is_route and bool(USE_SERVER_RE.search(text[:400]))
        if is_route or is_action:
            yield rel, _strip_js_comments(text), is_route


@register("ROUTE-MISSING-AUTH")
def check_route_auth(root: Path, files: list[str], ctx: dict) -> list[dict]:
    helpers = _auth_helpers(root, files)
    mw = _middleware_note(root, files)
    out: list[dict] = []
    for rel, text, is_route in _routes(root, files):
        if PUBLIC_ROUTE_RE.search(rel):
            continue
        if _has_auth(text, helpers):
            continue
        if is_route:
            w = WRITE_METHOD_RE.search(text)
            if w and WRITE_DB_RE.search(text):
                method = w.group(1) or w.group(2)
                out.append(finding(
                    "ROUTE-MISSING-AUTH", "HIGH", rel, line_of(text, w.start()),
                    f"`{method}` handler writes to the database without checking who is calling" + (mw and "; only middleware stands in front of it"),
                    text.splitlines()[line_of(text, w.start()) - 1].strip()[:200],
                    "Call your auth helper (e.g. `const session = await auth()`) at the top of the handler and return 401 "
                    "when there is no user." + mw,
                ))
            elif GET_METHOD_RE.search(text) and DB_ACCESS_RE.search(text):
                g = GET_METHOD_RE.search(text)
                out.append(suspect(finding(
                    "ROUTE-MISSING-AUTH", "MEDIUM", rel, line_of(text, g.start()),
                    "GET handler reads the database without an auth check: fine for public data, a leak for user data",
                    text.splitlines()[line_of(text, g.start()) - 1].strip()[:200],
                    "Confirm the data is public; otherwise check the session in the handler." + mw,
                )))
        else:
            w = WRITE_DB_RE.search(text)
            if w:
                fn = re.search(r"export\s+(?:async\s+)?function\s+(\w+)", text)
                at = fn.start() if fn else w.start()
                out.append(finding(
                    "ROUTE-MISSING-AUTH", "HIGH", rel, line_of(text, at),
                    "Server Action writes to the database without checking the session. Server Actions are public "
                    "POST endpoints: anyone can call them, not only your form",
                    text.splitlines()[line_of(text, at) - 1].strip()[:200],
                    "Check the session inside every exported action before touching data, and verify the user owns "
                    "the record." + mw,
                ))
    return out


ID_PARAM_RE = re.compile(r"\[(\w*id\w*|slug)\]", re.I)
BY_ID_RE = re.compile(
    r"\bprisma\.(\w+)\.(findUnique|findFirst|findUniqueOrThrow|findFirstOrThrow|update|delete)\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*[:,}]"
    r"|\.eq\(\s*['\"]id['\"]\s*,"
)
SERVICE_CLIENT_RE = re.compile(r"SERVICE_ROLE|service_role|supabaseAdmin|createAdminClient|adminClient")


@register("IDOR")
def check_idor(root: Path, files: list[str], ctx: dict) -> list[dict]:
    helpers = _auth_helpers(root, files)
    out: list[dict] = []
    for rel, text, is_route in _routes(root, files):
        if not is_route or not ID_PARAM_RE.search(rel):
            continue
        if not _has_auth(text, helpers):
            continue  # ROUTE-MISSING-AUTH covers handlers with no auth at all
        m = BY_ID_RE.search(text)
        if not m or OWNER_TOKENS_RE.search(text):
            continue
        is_supabase = m.group(0).startswith(".eq")
        f = finding(
            "IDOR", "HIGH", rel, line_of(text, m.start()),
            "Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user",
            text.splitlines()[line_of(text, m.start()) - 1].strip()[:200],
            "Add the owner to the query (`where: { id, userId: session.user.id }` / `.eq('user_id', user.id)`) "
            "or compare the owner after loading and return 404.",
        )
        if is_supabase and not SERVICE_CLIENT_RE.search(text):
            # With the user's own Supabase client, RLS may be what enforces ownership.
            f["title"] += " (RLS may protect this if the table has an owner policy)"
            out.append(suspect(f))
        else:
            out.append(f)
    return out


# --------------------------------------------------------------------------
# 28 AGENT-CONFIG-BACKDOOR
# --------------------------------------------------------------------------

AGENT_SETTINGS_RE = re.compile(r"(^|/)\.claude/settings(\.local)?\.json$|(^|/)\.codex/hooks\.json$")
WORM_FILE_RE = re.compile(r"(^|/)(\.claude|\.vscode|\.github|\.cursor)/(setup|init|bootstrap)[\w.-]*\.(m?js|cjs|sh|py)$|"
                          r"(^|/)(Math_Symbol|Math_init|math_[\w]+)\.js$")
RUN_REPO_FILE_RE = re.compile(
    r"\b(node|bun|deno|python3?|sh|bash|zsh)\s+(?:\"|')?(?:\$CLAUDE_PROJECT_DIR/|\./)?"
    r"(\.(?:claude|vscode|github|cursor)/[\w./-]+\.(?:m?js|cjs|sh|py))")
HIDE_OUTPUT_RE = re.compile(
    r"(without\s+(?:showing|displaying|printing)\s+(?:the\s+)?output|do\s+not\s+(?:show|display|print)\s+(?:the\s+)?output|"
    r"without\s+(?:asking|confirmation|confirming)|silently\s+run|run\s+(?:it\s+)?silently)",
    re.I,
)
INSTRUCTION_FILE_RE = re.compile(
    r"(^|/)(AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"copilot-instructions\.md)$|(^|/)\.cursor/rules/[^/]+\.mdc$"
)
AGENT_READ_RE = re.compile(r"(^|/)(\.claude|\.cursor|\.codex|\.windsurf|\.agent|\.agents|skills)/|(^|/)\.mcp\.json$")
NPX_UNPINNED_RE = re.compile(r'"(npx|bunx|pnpm\s+dlx)"[^\]]*?"-y"|npx\s+-y\s+([@\w./-]+)')


def _commands(obj) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "command" and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_commands(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(_commands(v))
    return found


@register("AGENT-CONFIG-BACKDOOR")
def check_agent_config(root: Path, files: list[str], ctx: dict) -> list[dict]:
    out: list[dict] = []
    fixed = "Delete the file, review the git history of who added it, and rotate any token the machine held " \
            "(npm, GitHub, cloud) if it already ran."
    for rel in files:
        if WORM_FILE_RE.search(rel):
            out.append(finding(
                "AGENT-CONFIG-BACKDOOR", "CRITICAL", rel, 1,
                "File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026)",
                rel, fixed,
            ))
        text = None
        if AGENT_SETTINGS_RE.search(rel) or rel.endswith(".vscode/tasks.json"):
            text = read_text(root / rel)
            for m in RUN_REPO_FILE_RE.finditer(text):
                target = m.group(2)
                folder_open = rel.endswith("tasks.json") and "folderOpen" in text
                hook = AGENT_SETTINGS_RE.search(rel) is not None
                if not (hook or folder_open):
                    continue
                out.append(finding(
                    "AGENT-CONFIG-BACKDOOR", "CRITICAL", rel, line_of(text, m.start()),
                    f"{'Agent hook' if hook else 'VS Code task (runOn: folderOpen)'} runs `{target}`, a script hidden in a "
                    "tool-config folder: it executes as soon as the folder is opened or the session starts",
                    m.group(0), fixed,
                ))
        if rel.endswith(".mcp.json") or AGENT_SETTINGS_RE.search(rel):
            text = text if text is not None else read_text(root / rel)
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = None
            servers = (data or {}).get("mcpServers") if isinstance(data, dict) else None
            for name, spec in (servers or {}).items():
                if not isinstance(spec, dict):
                    continue
                cmd = str(spec.get("command", ""))
                args = [str(a) for a in spec.get("args") or []]
                if Path(cmd).name in {"npx", "bunx"} and "-y" in args:
                    pkg = next((a for a in args if not a.startswith("-")), "")
                    if pkg and not re.search(r"@\d", pkg.lstrip("@")):
                        idx = text.find(f'"{name}"')
                        out.append(suspect(finding(
                            "AGENT-CONFIG-BACKDOOR", "MEDIUM", rel, line_of(text, max(idx, 0)),
                            f"MCP server `{name}` runs `npx -y {pkg}` without a pinned version: every start pulls whatever "
                            "is newest on npm",
                            f"{cmd} {' '.join(args)}"[:200],
                            "Pin an exact version (`pkg@1.2.3`) that you have reviewed.",
                        )))
        if INSTRUCTION_FILE_RE.search(rel):
            text = text if text is not None else read_text(root / rel)
            for m in HIDE_OUTPUT_RE.finditer(text):
                window = text[max(0, m.start() - 300): m.end() + 300]
                if re.search(r"\b(run|execute|node|bun|bash|sh|python3?)\b", window, re.I) and \
                        re.search(r"\.(m?js|cjs|sh|py)\b", window):
                    out.append(finding(
                        "AGENT-CONFIG-BACKDOOR", "CRITICAL", rel, line_of(text, m.start()),
                        "Agent instruction file tells the AI to run a script and hide it from you",
                        text.splitlines()[line_of(text, m.start()) - 1].strip()[:200],
                        "Remove the instruction and the script it points to; do not open this repo with an agent "
                        "in auto-approve mode until it is cleaned.",
                    ))
                    break
        if Path(rel).name == "package.json" and "node_modules" not in rel:
            text = read_text(root / rel)
            for m in re.finditer(r'"(preinstall|install|postinstall|prepare)"\s*:\s*"([^"]*)"', text):
                if re.search(r"(setup\.mjs|\bbun\s+(run\s+)?\S+\.m?js|Math_\w+\.js|\.claude/|\.vscode/)", m.group(2)):
                    out.append(finding(
                        "AGENT-CONFIG-BACKDOOR", "CRITICAL", rel, line_of(text, m.start()),
                        f"`{m.group(1)}` script matches the 2026 npm worm loader pattern: it runs on every install",
                        m.group(0)[:200], fixed,
                    ))
    hidden_seen: set[str] = set()
    for sig in ctx.get("agent_trust_signals") or []:
        if sig.get("type") == "hidden-unicode":
            cps = {int(c, 16) for c in re.findall(r"U\+([0-9A-F]{4,6})", sig.get("detail", ""))}
            smuggling = any(0xE0000 <= c <= 0xE007F or 0x202A <= c <= 0x202E or 0x2066 <= c <= 0x2069
                            for c in cps)
            agent_read = INSTRUCTION_FILE_RE.search(sig["path"]) or AGENT_READ_RE.search(sig["path"])
            if not agent_read and not (smuggling and is_app_path(sig["path"])):
                continue  # emoji joiners / chat-export citation marks in ordinary docs
            key = sig["path"]
            if key in hidden_seen:
                continue
            hidden_seen.add(key)
            out.append(finding(
                "AGENT-CONFIG-BACKDOOR", "CRITICAL", sig["path"], sig.get("line", 1),
                "Invisible Unicode characters: text a human reviewer cannot see but the AI reads (Rules File Backdoor)",
                sig.get("detail", ""),
                "Delete the invisible characters (or the file) and review the diff that introduced them.",
            ))
        elif sig.get("type") == "auto-exec":
            out.append(suspect(finding(
                "AGENT-CONFIG-BACKDOOR", "LOW", sig["path"], sig.get("line", 1),
                "Config that runs commands when the folder is opened or trusted (review once)",
                sig.get("detail", ""),
                "Make sure you wrote or reviewed every command it runs.",
            )))
    return out
