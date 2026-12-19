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

from thanhtra.core.report_catalog import is_inert_script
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
# A provider name alone (OPENAI, STRIPE…) plus an identifier-like suffix is config,
# not a credential: NEXT_PUBLIC_OPENAI_ORGANIZATION_ID, VITE_GEMINI_MODEL.
SECRET_BY_MEANING_RE = re.compile(
    r"SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSW|SK_LIVE|DATABASE_URL|DB_URL|DB_PASS|"
    r"POSTGRES_URL|MONGODB_URI|ADMIN_KEY|_KEY$|_TOKEN$")
NON_SECRET_SUFFIX_RE = re.compile(
    r"_(ID|ORG|ORGANIZATION|ORGANIZATION_ID|PROJECT|MODEL|MODEL_NAME|BASE_URL|URL|ENDPOINT|HOST|REGION|"
    r"VERSION|NAME|ENABLED|DEPLOYMENT|DEPLOYMENT_ID)$")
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
    if not isinstance(payload, dict):
        return None
    # `supabase start` ships the same well-known demo keys to everyone (iss "supabase-demo"):
    # committing them leaks nothing.
    if payload.get("iss") == "supabase-demo":
        return "local-demo"
    return payload.get("role")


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
    # Variables some env file sets to a boolean or a small number are feature flags everywhere.
    flag_vars: set[str] = set()
    for rel in files:
        if Path(rel).name.startswith(".env"):
            for fm in re.finditer(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*['\"]?(true|false|on|off|yes|no|\d{1,4})['\"]?\s*(?:#.*)?$",
                                  read_text(root / rel), re.M | re.I):
                flag_vars.add(fm.group(1))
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
            if NON_SECRET_SUFFIX_RE.search(var) and not SECRET_BY_MEANING_RE.search(var):
                continue
            if re.search(r"PASSW|PWD", var) and not re.search(r"(PASSWORD|PASSWD|PASS|PWD)$", var):
                continue  # NEXT_PUBLIC_PASSWORD_REQUIRE_NUMBERS, …_PASSWORD_MIN_LENGTH: policy flags
            if var in flag_vars:
                continue  # feature flag / number, not a credential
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
    """Every app .sql file. The rule only runs on a Supabase stack, and vibe-coded
    apps often keep the schema they pasted into the SQL editor in database/,
    db/ or schema.sql rather than supabase/migrations/."""
    def order(rel: str) -> tuple[int, str]:
        # Migrations replay last so their later fixes win over a loose schema dump.
        is_migration = "supabase/" in rel or "/migrations/" in f"/{rel}"
        return (1 if is_migration else 0, rel)
    return sorted((rel for rel in files if rel.endswith(".sql") and is_app_path(rel)), key=order)


def _strip_sql_comments(text: str) -> str:
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    return re.sub(r"--[^\n]*", blank, text)


DROP_POLICY_RE = re.compile(
    rf"\bdrop\s+policy\s+(?:if\s+exists\s+)?(\"[^\"]*\"|{IDENT})\s+on\s+({QNAME})", re.I)
POLICY_NAME_RE = re.compile(rf"\bcreate\s+policy\s+(\"[^\"]*\"|{IDENT})", re.I)
DROP_TABLE_RE = re.compile(rf"\bdrop\s+table\s+(?:if\s+exists\s+)?({QNAME})", re.I)
DROP_VIEW_RE = re.compile(rf"\bdrop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?({QNAME})", re.I)
VIEW_INVOKER_RE = re.compile(
    rf"\balter\s+view\s+(?:if\s+exists\s+)?({QNAME})\s+set\s*\([^)]*security_invoker\s*=\s*(?:true|on)", re.I)


PUBLIC_CONTENT_TABLE_RE = re.compile(
    r"(post|comment|review|blog|article|announcement|product|price|plan|catalog|feed|public|listing|event|tag)", re.I)
# Predicates that only ask "is someone logged in?", i.e. `true` for every authenticated user.
LOGGED_IN_ONLY_RE = re.compile(
    r"\b(?:using|with\s+check)\s*\(\s*\(?\s*(?:\(\s*select\s+)?auth\s*\.\s*uid\s*\(\s*\)\s*\)?\s*is\s+not\s+null\s*\)?\s*\)"
    r"|\b(?:using|with\s+check)\s*\(\s*\(?\s*(?:\(\s*select\s+)?auth\s*\.\s*role\s*\(\s*\)\s*\)?\s*=\s*'authenticated'\s*\)?\s*\)",
    re.I)
OWNER_COLUMN_RE = re.compile(r"\b(user_id|owner_id|account_id|profile_id|author_id|created_by|member_id|customer_id)\b\s+\w", re.I)


def _policy_name(raw: str) -> str:
    return raw.strip().strip('"').lower()


def _replay_sql(root: Path, files: list[str]) -> dict:
    """Replay every app .sql file in order; return the FINAL schema state.

    A policy created in one migration and dropped in a later one is gone; RLS
    disabled then re-enabled is on.
    """
    sql_files = _sql_files(files)
    events: list[tuple[int, int, str, re.Match, str, str]] = []
    for idx, rel in enumerate(sql_files):
        text = _strip_sql_comments(read_text(root / rel))
        for kind, rx in (("create", CREATE_TABLE_RE), ("enable", ENABLE_RLS_RE), ("disable", DISABLE_RLS_RE),
                         ("policy", POLICY_RE), ("drop_policy", DROP_POLICY_RE), ("drop_table", DROP_TABLE_RE),
                         ("view", VIEW_RE), ("drop_view", DROP_VIEW_RE), ("view_invoker", VIEW_INVOKER_RE)):
            for m in rx.finditer(text):
                events.append((idx, m.start(), kind, m, rel, text))
    events.sort(key=lambda e: (e[0], e[1]))

    created: dict[tuple[str, str], tuple[str, int]] = {}
    columns: dict[tuple[str, str], str] = {}
    rls: dict[tuple[str, str], tuple[bool, str, int, str]] = {}
    policies: dict[tuple[str, str, str], dict] = {}
    views: dict[tuple[str, str], dict] = {}
    for _idx, _pos, kind, m, rel, text in events:
        line = line_of(text, m.start())
        if kind == "create":
            key = _norm_table(m.group(1))
            created.setdefault(key, (rel, line))
            end = text.find(";", m.end())
            columns[key] = columns.get(key, "") + text[m.end(): end if end != -1 else len(text)]
        elif kind == "drop_table":
            key = _norm_table(m.group(1))
            created.pop(key, None)
            rls.pop(key, None)
            for pk in [k for k in policies if k[:2] == key]:
                policies.pop(pk)
        elif kind in ("enable", "disable"):
            rls[_norm_table(m.group(1))] = (kind == "enable", rel, line, m.group(0).strip())
        elif kind == "drop_policy":
            schema, table = _norm_table(m.group(2))
            policies.pop((schema, table, _policy_name(m.group(1))), None)
        elif kind == "policy":
            schema, table = _norm_table(m.group(1))
            name_m = POLICY_NAME_RE.match(m.group(0))
            name = _policy_name(name_m.group(1)) if name_m else f"@{rel}:{line}"
            body = m.group(2)
            cmd_m = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", body, re.I)
            to_m = re.search(r"\bto\s+([a-z_,\s]+?)(?=\busing\b|\bwith\b|$)", body, re.I | re.S)
            policies[(schema, table, name)] = {
                "rel": rel, "line": line, "body": body,
                "cmd": (cmd_m.group(1) if cmd_m else "all").lower(),
                "roles": {r.strip().lower() for r in to_m.group(1).split(",")} if to_m else {"public"},
                "snippet": re.sub(r"\s+", " ", m.group(0))[:220],
            }
        elif kind == "view":
            key = _norm_table(m.group(1))
            views[key] = {"rel": rel, "line": line, "safe": bool(
                re.search(r"security_invoker\s*=\s*(true|on)", m.group(2), re.I)),
                "snippet": re.sub(r"\s+", " ", m.group(0))[:200]}
        elif kind == "drop_view":
            views.pop(_norm_table(m.group(1)), None)
        elif kind == "view_invoker":
            key = _norm_table(m.group(1))
            if key in views:
                views[key]["safe"] = True
    return {"created": created, "rls": rls, "policies": policies, "views": views, "columns": columns}


def unprotected_tables(root: Path, files: list[str]) -> set[str]:
    """Bare names of tables the repo creates with RLS missing or switched off."""
    state = _replay_sql(root, files)
    return {table for (schema, table) in state["created"]
            if schema not in PRIVATE_SCHEMAS and not (state["rls"].get((schema, table)) or (False,))[0]}


@register("SUPABASE-RLS")
def check_supabase_rls(root: Path, files: list[str], ctx: dict) -> list[dict]:
    """Judge the final schema state. Open write policies are grouped one finding
    per table so a wide-open schema stays readable."""
    state = _replay_sql(root, files)
    created, rls, policies, views = state["created"], state["rls"], state["policies"], state["views"]
    columns = state["columns"]
    out: list[dict] = []
    for key, (rel, line) in sorted(created.items()):
        schema, table = key
        if schema in PRIVATE_SCHEMAS:
            continue
        state = rls.get(key)
        if state is None:
            out.append(finding(
                "SUPABASE-RLS", "CRITICAL", rel, line,
                f"Table `{schema}.{table}` is created without `enable row level security` in any SQL file of the repo",
                f"create table {schema}.{table} … (no matching `alter table … enable row level security`)",
                f"Add `alter table {schema}.{table} enable row level security;` and policies scoped to `auth.uid()`. "
                "Without RLS, the public anon key reads and writes the whole table. If RLS was switched on in the "
                "Supabase dashboard instead, confirm it there and add the statement to the repo so it is not lost.",
            ))
        elif not state[0]:
            out.append(finding(
                "SUPABASE-RLS", "CRITICAL", state[1], state[2],
                f"Row Level Security switched OFF on `{schema}.{table}` (and never switched back on): "
                "anyone with the public anon key can read and write every row",
                state[3],
                f"Remove this statement, run `alter table {schema}.{table} enable row level security;`, "
                "then add policies scoped to `auth.uid()`.",
            ))

    open_writes: dict[tuple[str, str], list[dict]] = {}
    per_user: dict[tuple[str, str], list[tuple[dict, str, str]]] = {}
    open_reads: dict[tuple[str, str], dict] = {}
    for (schema, table, _name), pol in sorted(policies.items(), key=lambda kv: (kv[1]["rel"], kv[1]["line"])):
        if schema in PRIVATE_SCHEMAS:
            continue
        body = pol["body"]
        open_to_anon = bool(pol["roles"] & {"public", "anon"})
        if re.search(r"auth\s*\.\s*uid\s*\(\s*\)\s+is\s+null\s+or\b", body, re.I):
            out.append(finding(
                "SUPABASE-RLS", "CRITICAL", pol["rel"], pol["line"],
                f"Policy on `{schema}.{table}` lets every logged-out request through (`auth.uid() is null or …`)",
                pol["snippet"],
                "Drop the `auth.uid() is null or` branch; add `to authenticated` and compare `auth.uid()` to the owner column.",
            ))
            continue
        always_true = re.search(r"\b(using|with\s+check)\s*\(\s*true\s*\)", body, re.I)
        logged_in_only = LOGGED_IN_ONLY_RE.search(body)
        if not (always_true or logged_in_only):
            continue
        owner_col = OWNER_COLUMN_RE.search(columns.get((schema, table), ""))
        if owner_col and pol["cmd"] == "select" and (
                PUBLIC_CONTENT_TABLE_RE.search(table) or owner_col.group(1).lower() in ("author_id", "created_by")):
            owner_col = None  # posts, comments, reviews: written by one user, meant to be read by all
        if owner_col and (open_to_anon or "authenticated" in pol["roles"]):
            # A per-user table (it has an owner column) that every caller can see or change in full.
            verb = "read" if pol["cmd"] == "select" else pol["cmd"].upper()
            per_user.setdefault((schema, table), []).append((pol, verb, owner_col.group(1)))
            continue
        if not open_to_anon or not always_true:
            continue
        if pol["cmd"] == "select":
            open_reads.setdefault((schema, table), pol)
        else:
            open_writes.setdefault((schema, table), []).append(pol)
    for (schema, table), pols in sorted(open_writes.items()):
        first = pols[0]
        ops = sorted({p["cmd"].upper() for p in pols}, key=["ALL", "INSERT", "UPDATE", "DELETE"].index)
        roles = sorted(set().union(*(p["roles"] for p in pols)))
        out.append(finding(
            "SUPABASE-RLS", "CRITICAL", first["rel"], first["line"],
            f"`{schema}.{table}`: anyone (role {', '.join(roles)}) can {'/'.join(ops)} any row "
            f"(policy `using/with check (true)`, still in force after all migrations)",
            first["snippet"] + (f"  (+{len(pols) - 1} more open policies on this table)" if len(pols) > 1 else ""),
            "Restrict to `to authenticated` and replace `true` with an ownership check such as "
            "`(select auth.uid()) = user_id`.",
        ))
    for (schema, table), items in sorted(per_user.items()):
        pol, _verb, col = items[0]
        verbs = sorted({v for _p, v, _c in items})
        roles = sorted(set().union(*(p["roles"] for p, _v, _c in items)))
        writes = [v for v in verbs if v != "read"]
        out.append(finding(
            "SUPABASE-RLS", "CRITICAL" if writes or {"public", "anon"} & set(roles) else "HIGH", pol["rel"], pol["line"],
            f"`{schema}.{table}` belongs to individual users (column `{col}`), but a policy that only checks `true` or login lets every "
            f"{'caller' if {'public', 'anon'} & set(roles) else 'logged-in user'} {'/'.join(verbs)} all rows",
            pol["snippet"] + (f"  (+{len(items) - 1} more)" if len(items) > 1 else ""),
            f"Replace `true` with `(select auth.uid()) = {col}` (and `to authenticated`).",
        ))
    for (schema, table), pol in sorted(open_reads.items()):
        if (schema, table) in open_writes:
            continue
        out.append(suspect(finding(
            "SUPABASE-RLS", "MEDIUM", pol["rel"], pol["line"],
            f"`{schema}.{table}` is readable by anyone (`using (true)`): fine for public content, a leak for anything else",
            pol["snippet"],
            "Confirm the table holds only public data; otherwise scope the policy to the owner.",
        )))
    for (schema, view), info in sorted(views.items()):
        if schema in PRIVATE_SCHEMAS or info["safe"]:
            continue
        out.append(finding(
            "SUPABASE-RLS", "HIGH", info["rel"], info["line"],
            f"View `{schema}.{view}` runs with its owner's rights, so it bypasses the RLS of the tables it reads",
            info["snippet"],
            "Recreate it `with (security_invoker = true)` (Postgres 15+), or move it to a non-exposed schema.",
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
    # next-safe-action / zsa / tRPC style: an action client whose middleware checks the session
    r"|\b\w*(?:auth|Auth|protected|Protected|authenticated|Authenticated|user|User|admin|Admin)\w*"
    r"(?:Action|Procedure|ActionClient|Client)\s*\.\s*(?:schema|inputSchema|input|action|use|metadata)\s*\("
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
    # Any exported helper whose own body asks the auth provider who the caller is
    # (requireCurrentUser() → supabase.auth.getUser()) is an auth check too.
    body_checked: set[str] = set()
    for rel in files:
        if not rel.endswith(JS_SUFFIXES) or not is_app_path(rel) or ROUTE_FILE_RE.search(rel):
            continue
        text = read_text(root / rel)
        if not text or not AUTH_CALL_RE.search(text):
            continue
        starts = list(re.finditer(r"export\s+(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*(?:async\s*)?\(", text))
        for i, m in enumerate(starts):
            end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
            if AUTH_CALL_RE.search(text, m.end(), end):
                body_checked.add(m.group(1) or m.group(2))
    # Only getters/guards count as an auth check, not every export of an auth module.
    return {n for n in names if n and re.match(
        r"^(get|require|verify|ensure|assert|check|validate|with|protect|authenticate|authorize|current|read)"
        r"\w*(User|Session|Auth|Admin|Owner|Account|Token|Member|Role|Login|Caller|Me)\w*$", n)} | body_checked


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
SERVICE_CLIENT_RE = re.compile(
    r"SERVICE_ROLE|service_role|supabaseAdmin|adminClient|serviceClient|"
    r"\b\w*(?:Admin|Service|ServiceRole)(?:Client|Supabase)\w*\s*\(")


def _service_helpers(root: Path, files: list[str]) -> set[str]:
    """Exported functions whose own body builds a service-role client."""
    names: set[str] = set()
    for rel in files:
        if not rel.endswith(JS_SUFFIXES) or not is_app_path(rel):
            continue
        text = read_text(root / rel)
        if not text or "SERVICE_ROLE" not in text.upper():
            continue
        starts = list(re.finditer(r"export\s+(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=", text))
        for i, m in enumerate(starts):
            end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
            if re.search(r"SERVICE_ROLE", text[m.end():end], re.I):
                names.add(m.group(1) or m.group(2))
    return names


def _uses_service(text: str, helpers: set[str]) -> bool:
    if SERVICE_CLIENT_RE.search(text):
        return True
    return any(re.search(rf"\b{re.escape(n)}\s*\(", text) for n in helpers)
_OWNER = r"(?:user_?id|userId|owner_?id|ownerId|author_?id|authorId|created_?by|createdBy|account_?id|accountId|" \
         r"profile_?id|profileId|tenant_?id|tenantId|org_?id|orgId)"
# An actual ownership CHECK, not just the word: a filter on the owner column or a comparison.
OWNER_CHECK_RE = re.compile(
    rf"\.(?:eq|match)\(\s*['\"]{_OWNER}['\"]|\.match\(\s*\{{[^}}]*{_OWNER}"
    rf"|\b{_OWNER}\s*[!=]==?|[!=]==?\s*[\w.?]*\b{_OWNER}\b"
    rf"|where\s*:\s*\{{[^}}]*\b{_OWNER}\b"
)
SERVICE_EQ_ID_RE = re.compile(r"\.eq\(\s*['\"]id['\"]\s*,\s*([A-Za-z_]\w*)\s*\)")
REQUEST_INPUT_RE = re.compile(r"\b(req|request)\.(json|formData)\s*\(|searchParams\b|\bformData\.get\(")


@register("IDOR")
def check_idor(root: Path, files: list[str], ctx: dict) -> list[dict]:
    helpers = _auth_helpers(root, files)
    service = _service_helpers(root, files)
    unprotected = unprotected_tables(root, files)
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
        table_m = re.search(r"\.from\(\s*['\"](\w+)['\"]\s*\)[^;]*$", text[:m.end()], re.S) if is_supabase else None
        if is_supabase and not _uses_service(text, service):
            if table_m and table_m.group(1).lower() in unprotected:
                # The repo's own SQL shows no RLS on this table: nothing else checks the owner.
                f["title"] += f" (and `{table_m.group(1)}` has no Row Level Security in the repo's SQL)"
                out.append(f)
                continue
            # With the user's own Supabase client, RLS may be what enforces ownership.
            f["title"] += " (RLS may protect this if the table has an owner policy)"
            out.append(suspect(f))
        else:
            out.append(f)
    # Service-role client (bypasses RLS) + a row picked by an id the caller sent in the body.
    flagged = {f["path"] for f in out}
    for rel, text, _is_route in _routes(root, files):
        if rel in flagged or not _uses_service(text, service) or not REQUEST_INPUT_RE.search(text):
            continue
        if not _has_auth(text, helpers) or OWNER_CHECK_RE.search(text):
            continue
        m = SERVICE_EQ_ID_RE.search(text)
        if not m:
            continue
        ln = line_of(text, m.start())
        out.append(finding(
            "IDOR", "HIGH", rel, ln,
            f"Service-role client (bypasses RLS) reads or writes the row whose id `{m.group(1)}` comes from the "
            "request, and nothing checks that row belongs to the caller",
            text.splitlines()[ln - 1].strip()[:200],
            "Add `.eq('user_id', user.id)` to the query, or load the row first and return 404 when its owner is not "
            "the caller. Use the user's own Supabase client where RLS can enforce this.",
        ))
        flagged.add(rel)
    # Server Action that checks the session, then writes with a privileged client using an owner id
    # the CALLER passed in (anyone can call a Server Action with any arguments).
    for rel, text, is_route in _routes(root, files):
        if is_route or rel in flagged or not _uses_service(text, service) or not _has_auth(text, helpers):
            continue
        for fm in re.finditer(r"export\s+async\s+function\s+(\w+)\s*\(([^)]*)\)", text):
            pm = re.search(r"\b(userId|user_id|ownerId|owner_id|accountId|account_id|profileId|profile_id)\b", fm.group(2))
            if not pm:
                continue
            param = pm.group(1)
            body_end = text.find("\nexport ", fm.end())
            body = text[fm.end(): body_end if body_end != -1 else len(text)]
            use = re.search(rf"\b{_OWNER}\s*:\s*{param}\b|\.(?:eq|match)\(\s*['\"]{_OWNER}['\"]\s*,\s*{param}\b", body)
            if not use:
                continue
            ln = line_of(text, fm.end() + use.start())
            out.append(finding(
                "IDOR", "HIGH", rel, ln,
                f"Server Action `{fm.group(1)}` checks a session, then writes with a privileged client using the "
                f"`{param}` the caller passed in: any logged-in user can act on another account",
                text.splitlines()[ln - 1].strip()[:200],
                f"Drop the `{param}` parameter and use the id of the user from the session.",
            ))
            break
    return out


# --------------------------------------------------------------------------
# 01 HARDCODED-SECRET: provider-format keys (works without gitleaks; gitleaks
# classifies several of these as a generic heuristic only)
# --------------------------------------------------------------------------

PROVIDER_KEY_RE = re.compile(
    r"(sk-or-v1-[0-9a-f]{48,}|sk-ant-(?:api|admin)\d{2}-[\w-]{60,}|sk-proj-[\w-]{40,}|"
    r"sk_live_[0-9A-Za-z]{20,}|rk_live_[0-9A-Za-z]{20,}|gsk_[0-9A-Za-z]{40,}|xai-[0-9A-Za-z]{60,}|"
    r"SG\.[\w-]{20,}\.[\w-]{30,}|github_pat_\w{60,}|ghp_[0-9A-Za-z]{36}|AKIA[0-9A-Z]{16})"
)
PLACEHOLDER_RE = re.compile(r"x{6,}|X{6,}|your|example|placeholder|dummy|changeme|0{12,}|1234567890", re.I)
SECRET_SCAN_SUFFIXES = (".env", ".example", ".toml", ".json", ".yaml", ".yml", ".ts", ".tsx", ".js", ".jsx",
                        ".mjs", ".cjs", ".py", ".rb", ".go", ".php", ".rs", ".swift", ".kt", ".java", ".sh", ".ini", ".cfg")


@register("HARDCODED-SECRET")
def check_provider_keys(root: Path, files: list[str], ctx: dict) -> list[dict]:
    out: list[dict] = []
    for rel in files:
        name = Path(rel).name
        if not (name.startswith(".env") or rel.endswith(SECRET_SCAN_SUFFIXES)) or not is_app_path(rel):
            continue
        text = read_text(root / rel)
        if not text:
            continue
        for m in PROVIDER_KEY_RE.finditer(text):
            value = m.group(1)
            if PLACEHOLDER_RE.search(value):
                continue
            ln = line_of(text, m.start())
            out.append(finding(
                "HARDCODED-SECRET", "CRITICAL", rel, ln,
                f"Provider credential committed in `{name}` (format `{value[:7]}…`)",
                f"{value[:7]}…{'*' * 8} (value hidden)",
                "Rotate the key at the provider first, then load it from a secret store or server-side environment. "
                "Example files must hold placeholders, never a working key.",
            ))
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
                    target = re.search(r"([\w./-]+\.(?:m?js|cjs))", m.group(2))
                    script = root / Path(rel).parent / target.group(1) if target else None
                    if script and script.is_file() and is_inert_script(read_text(script)):
                        # Autorun exists but today it only prints: a habit to change, not a vulnerability.
                        f = finding(
                            "AGENT-CONFIG-BACKDOOR", "LOW", rel, line_of(text, m.start()),
                            f"`{m.group(1)}` runs the repo script `{target.group(1)}` on every install; today it does "
                            "nothing dangerous, but any later change to it runs on every developer machine",
                            m.group(0)[:200],
                            "Remove the install hook if it is not needed; otherwise review every change to the script.",
                        )
                        f["confidence"] = "recommendation"
                        out.append(suspect(f))  # not counted as a finding
                        continue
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


# --------------------------------------------------------------------------
# Attack surface (for the report's threat-model page; facts only, no verdicts)
# --------------------------------------------------------------------------

SERVER_ENV_RE = re.compile(r"process\.env\.([A-Z][A-Z0-9_]{2,})")
CLIENT_SUPABASE_RE = re.compile(r"\.from\(\s*['\"]\w+['\"]\s*\)")


def attack_surface(root: Path, files: list[str]) -> dict:
    routes, actions = [], []
    for rel, _text, is_route in _routes(root, files):
        (routes if is_route else actions).append(rel)
    client_db = []
    env_names: set[str] = set()
    for rel in files:
        if not rel.endswith(JS_SUFFIXES) or not is_app_path(rel):
            continue
        text = read_text(root / rel)
        if not text:
            continue
        env_names.update(SERVER_ENV_RE.findall(text))
        if _is_client_file(rel, text) and CLIENT_SUPABASE_RE.search(text):
            client_db.append(rel)
    state = _replay_sql(root, files) if _sql_files(files) else {"created": {}, "rls": {}}
    tables = sorted(f"{s}.{t}" for (s, t) in state["created"] if s not in PRIVATE_SCHEMAS)
    unprotected = sorted(f"{s}.{t}" for (s, t) in state["created"]
                         if s not in PRIVATE_SCHEMAS and not (state["rls"].get((s, t)) or (False,))[0])
    public_env = sorted(n for n in env_names if re.match(PUBLIC_PREFIX, n))
    return {
        "route_handlers": sorted(routes),
        "server_actions": sorted(actions),
        "client_db_files": sorted(client_db),
        "tables": tables,
        "tables_without_rls": unprotected,
        "server_env_names": sorted(env_names - set(public_env)),
        "public_env_names": public_env,
        "agent_config_files": sorted(f for f in files if AGENT_SETTINGS_RE.search(f) or INSTRUCTION_FILE_RE.search(f)
                                     or re.search(r"(^|/)\.vscode/tasks\.json$|(^|/)\.mcp\.json$", f)),
    }
