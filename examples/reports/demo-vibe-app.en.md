# Thanh Tra security report

## Scope

- **Scanned folder:** `demo-vibe-app`
- **Commit:** `507e0fef8114` (Branch `main`)
- **Generated:** 2026-12-21T07:47:54.763871+00:00
- **Files read:** 10
- **Detected stack:** agent-config, nextjs, supabase
- **Rules run:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Rules skipped:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Method

Thanh Tra 1.5.0. Certain-tier evidence comes from deterministic checkers (reads code and SQL; does not run the app or send source code anywhere; osv-scanner sends only package names and versions to osv.dev). Borrowed tools: gitleaks 8.30.1, osv-scanner 2.8.0, semgrep not installed. The Suspect tier is keyword matches, for reference only.

- **Reviewed by (person / model):** Claude Opus 5.5 (claude-opus-5-5) — read every Certain finding against the code
- **Positioning:** AI-assisted static security review: deterministic scanner plus an AI reading the code against Thanh Tra's rules. No human security expert reads the code, nothing is attacked on the running app, and this is not a guarantee that the app is secure.

## Certain findings (7) — CRITICAL 5 · HIGH 2

Each item below has definite evidence in the code. This is what needs fixing.

| # | ID | Severity | Confidence | Rule | Location | Issue |
|---|---|---|---|---|---|---|
| 1 | `TT-9200a2` | CRITICAL | Visible in the code | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:8` | Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts |
| 2 | `TT-804b38` | CRITICAL | Visible in the code | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs:1` | File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026) |
| 3 | `TT-13b0d6` | CRITICAL | Visible in the code | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx:5` | Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads |
| 4 | `TT-14a7dd` | CRITICAL | Depends on configuration | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:2` | Table `public.notes` is created without `enable row level security` in any SQL file of the repo |
| 5 | `TT-6e5959` | CRITICAL | Visible in the code | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations) |
| 6 | `TT-d9222e` | HIGH | Visible in the code | `IDOR` | `src/app/api/notes/[id]/route.ts:9` | Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL) |
| 7 | `TT-08c1db` | HIGH | Visible in the code | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts:4` | `POST` handler writes to the database without checking who is calling; only middleware stands in front of it |

### [1] `TT-9200a2` CRITICAL — AGENT-CONFIG-BACKDOOR — `.claude/settings.json:8`

**Issue:** Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts

**Evidence:**

```
node .claude/setup.mjs
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** CRITICAL: config runs a hidden command when the folder is opened, shaped like known malware.
- **Effort to fix:** Small

**Fix:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

**Acceptance criteria:** The autorun is removed, or someone on the team has read it and recorded why it stays; a rescan no longer lists a Certain finding.

### [2] `TT-804b38` CRITICAL — AGENT-CONFIG-BACKDOOR — `.claude/setup.mjs:1`

**Issue:** File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026)

**Evidence:**

```
.claude/setup.mjs
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** CRITICAL: config runs a hidden command when the folder is opened, shaped like known malware.
- **Effort to fix:** Small

**Fix:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

**Acceptance criteria:** The autorun is removed, or someone on the team has read it and recorded why it stays; a rescan no longer lists a Certain finding.

### [3] `TT-13b0d6` CRITICAL — CLIENT-EXPOSED-SECRET — `src/components/AdminPanel.tsx:5`

**Issue:** Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads

**Evidence:**

```
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** CRITICAL: the key shipped to the browser bypasses all permissions (service role).
- **Effort to fix:** Medium

**Fix:** Rename it without the public prefix and read it only in server code (route handler, Server Action, edge function). Rotate the key: assume it has already been copied from the deployed JS.

**Acceptance criteria:** The old key is revoked at the provider; the variable name no longer appears in the build output (`.next/static`); a rescan no longer lists this finding.

### [4] `TT-14a7dd` CRITICAL — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:2`

**Issue:** Table `public.notes` is created without `enable row level security` in any SQL file of the repo

**Evidence:**

```
create table public.notes … (no matching `alter table … enable row level security`)
```

- **Confidence:** Depends on configuration. The code shows the risk; whether it is real depends on settings outside the repo (dashboard, environment) that Thanh Tra cannot see.
- **Why this severity:** CRITICAL: outsiders can write or change data, or read it without logging in.
- **Effort to fix:** Medium

**Fix:** Add `alter table public.notes enable row level security;` and policies scoped to `auth.uid()`. Without RLS, the public anon key reads and writes the whole table. If RLS was switched on in the Supabase dashboard instead, confirm it there and add the statement to the repo so it is not lost.

**Acceptance criteria:** Every table in schema `public` has RLS on; user A cannot read or change user B's rows (tested with the anon key and with a session); a rescan no longer lists this finding.

### [5] `TT-6e5959` CRITICAL — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:15`

**Issue:** `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations)

**Evidence:**

```
create policy "Anyone can update profiles" on public.profiles for update using (true)  (+1 more open policies on this table)
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** CRITICAL: outsiders can write or change data, or read it without logging in.
- **Effort to fix:** Medium

**Fix:** Restrict to `to authenticated` and replace `true` with an ownership check such as `(select auth.uid()) = user_id`.

**Acceptance criteria:** Every table in schema `public` has RLS on; user A cannot read or change user B's rows (tested with the anon key and with a session); a rescan no longer lists this finding.

### [6] `TT-d9222e` HIGH — IDOR — `src/app/api/notes/[id]/route.ts:9`

**Issue:** Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL)

**Evidence:**

```
const { data } = await supabase.from("notes").select("*").eq("id", id).single();
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** HIGH: needs a login, but reads or changes other users' data.
- **Effort to fix:** Small

**Fix:** Add the owner to the query (`where: { id, userId: session.user.id }` / `.eq('user_id', user.id)`) or compare the owner after loading and return 404.

**Acceptance criteria:** User A calling with user B's record id gets 403/404; a rescan no longer lists this finding.

### [7] `TT-08c1db` HIGH — ROUTE-MISSING-AUTH — `src/app/api/notes/route.ts:4`

**Issue:** `POST` handler writes to the database without checking who is calling; only middleware stands in front of it

**Evidence:**

```
export async function POST(req: Request) {
```

- **Confidence:** Visible in the code. The flaw is visible in the code and does not depend on outside settings.
- **Why this severity:** HIGH: anonymous callers write or change data.
- **Effort to fix:** Small

**Fix:** Call your auth helper (e.g. `const session = await auth()`) at the top of the handler and return 401 when there is no user. `src/middleware.ts` exists, but Next.js treats middleware as an optimisation, not an auth boundary (Dec 2026: middleware bypasses are no longer security bugs) — each handler must check auth itself.

**Acceptance criteria:** Calling without a session returns 401 and changes nothing; a rescan no longer lists this finding.

## Dependencies with published vulnerabilities (0 packages, 0 advisories)

No dependency with a published vulnerability (or not checked, see Gaps).

## Threat model

**Context supplied by the client:**

> Personal notes app (demo). Users sign up with email; each user sees only their own notes.
> Sensitive data: note contents (may hold private information) and profile names.
> Hosting: Vercel (Next.js) + Supabase Cloud. Admin tasks run from a small admin panel.

**Assets**

- Data tables: `public.notes (RLS not enabled)`, `public.profiles`
- Server-side environment variables (names only): none

**Entry points**

- Route handlers: 2; Server Actions: 0
- Client files querying Supabase directly: `src/components/AdminPanel.tsx`
- Agent / editor config files: `.claude/settings.json`

**Trust boundaries**

- Browser ↔ Supabase: whoever holds the anon key (everyone) can read and write what RLS allows.
- Browser ↔ route / Server Action: each handler must check the caller itself; middleware is not a boundary.
- Server code holding the service role bypasses RLS, so every id taken from a request must be checked against its owner.
- Developer machine ↔ repo: hooks, tasks and agent instruction files can run commands when the folder is opened.

## Not checked

By OWASP ASVS 5.0 chapter (mapped per chapter, not yet per L1 requirement). Chapters marked not checked need a human reviewer or a pentest.

| Chapter | Thanh Tra checks | With |
|---|---|---|
| V1 Encoding and Sanitization | Keyword scan only (appendix) | SQL-INJECTION, XSS, COMMAND-INJECTION, PATH-TRAVERSAL |
| V2 Validation and Business Logic | Not checked | — |
| V3 Web Frontend Security | Keyword scan only (appendix) | CORS-MISCONFIG, CSRF |
| V4 API and Web Service | Yes (Certain tier, partly) | ROUTE-MISSING-AUTH (Next.js); MASS-ASSIGNMENT keyword only |
| V5 File Handling | Keyword scan only (appendix) | UNRESTRICTED-FILE-UPLOAD, PATH-TRAVERSAL |
| V6 Authentication | Keyword scan only (appendix) | BRUTE-FORCE, MISSING-RATE-LIMIT, WEAK-PASSWORD-HASHING |
| V7 Session Management | Not checked | — |
| V8 Authorization | Yes (Certain tier, partly) | SUPABASE-RLS, IDOR, ROUTE-MISSING-AUTH (Next.js / Supabase) |
| V9 Self-contained Tokens | Keyword scan only (appendix) | JWT-NONE-ALGORITHM; service_role JWT in client is certain |
| V10 OAuth and OIDC | Not checked | — |
| V11 Cryptography | Keyword scan only (appendix) | INSECURE-RANDOMNESS, WEAK-PASSWORD-HASHING |
| V12 Secure Communication | Not checked | — |
| V13 Configuration | Yes (Certain tier, partly) | HARDCODED-SECRET (gitleaks), CLIENT-EXPOSED-SECRET, AGENT-CONFIG-BACKDOOR |
| V14 Data Protection | Yes (Certain tier, partly) | CLIENT-EXPOSED-SECRET; data classification not checked |
| V15 Secure Coding and Architecture | Yes (Certain tier, partly) | OUTDATED-DEPENDENCY (osv-scanner); SLOPSQUATTING, RACE-CONDITION keyword only |
| V16 Security Logging and Error Handling | Keyword scan only (appendix) | EXCEPTION-MISHANDLING, VERBOSE-ERROR-DEBUG-MODE |
| V17 WebRTC | Not checked | — |

**Gaps (could not be checked)**

- Dependency check skipped (--no-audit): published CVEs in dependencies were not checked.

## Re-test after fixes

After fixing, rescan with `--retest-of <this scan's JSON>` to see which findings are gone, which remain and which are new. Every finding has a `TT-…` ID that stays the same between scans.

## Appendix: suspect spots (not counted as findings)

Keyword matches. Most are benign; read when you have time. Not counted as findings.

| Rule | Location | Issue |
|---|---|---|
| `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:1` | Config that runs commands when the folder is opened or trusted (review once) |

| Rule | Spots | Examples |
|---|---|---|
| `BROKEN-ACCESS-CONTROL` | 5 | `src/app/api/notes/route.ts:5`, `src/app/api/notes/route.ts:7`, `src/components/AdminPanel.tsx:5` |
| `BRUTE-FORCE` | 1 | `src/middleware.ts:5` |
| `MISSING-RATE-LIMIT` | 1 | `src/middleware.ts:5` |

---

_Automated report, not a pentest. Certain findings should still be confirmed by someone who knows the code before fixing._
