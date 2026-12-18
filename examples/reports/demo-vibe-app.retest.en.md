# Thanh Tra security report

## Scope

- **Scanned folder:** `demo-vibe-app`
- **Commit:** `66c40089cc73` (Branch `main`)
- **Generated:** 2026-12-18T09:10:25.812093+00:00
- **Files read:** 7
- **Detected stack:** nextjs, supabase
- **Rules run:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Rules skipped:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Method

Thanh Tra 1.4.1. Certain-tier evidence comes from deterministic checkers (reads code and SQL; does not run the app or send source code anywhere; osv-scanner sends only package names and versions to osv.dev). Borrowed tools: gitleaks 8.30.1, osv-scanner 2.8.0, semgrep not installed. The Suspect tier is keyword matches, for reference only.

- **Reviewed by (person / model):** Claude Opus 5.5 (claude-opus-5-5) — read every Certain finding against the code

## Certain findings (0)

No certain findings for the rules that ran.

## Dependencies with published vulnerabilities (0 packages, 0 advisories)

No dependency with a published vulnerability (or not checked, see Gaps).

## Threat model

**Context supplied by the client:**

> Personal notes app (demo). Users sign up with email; each user sees only their own notes.
> Sensitive data: note contents (may hold private information) and profile names.
> Hosting: Vercel (Next.js) + Supabase Cloud. Admin tasks run from a small admin panel.

**Assets**

- Data tables: `public.notes`, `public.profiles`
- Server-side environment variables (names only): none

**Entry points**

- Route handlers: 2; Server Actions: 0
- Client files querying Supabase directly: none
- Agent / editor config files: none

**Trust boundaries**

- Browser ↔ Supabase: whoever holds the anon key (everyone) can read and write what RLS allows.
- Browser ↔ route / Server Action: each handler must check the caller itself; middleware is not a boundary.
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

Compared with scan of 2026-12-18T09:10:24.094854+00:00 (`b6f3f681a064`)

| ID | Rule | Location | Status |
|---|---|---|---|
| `TT-08c1db` | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts` | Fixed |
| `TT-13b0d6` | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx` | Fixed |
| `TT-14a7dd` | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql` | Fixed |
| `TT-6e5959` | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql` | Fixed |
| `TT-804b38` | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs` | Fixed |
| `TT-9200a2` | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json` | Fixed |
| `TT-d9222e` | `IDOR` | `src/app/api/notes/[id]/route.ts` | Fixed |

## Appendix: suspect spots (not counted as findings)

Keyword matches. Most are benign; read when you have time. Not counted as findings.

| Rule | Location | Issue |
|---|---|---|
| `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles` is readable by anyone (`using (true)`): fine for public content, a leak for anything else |

| Rule | Spots | Examples |
|---|---|---|
| `BROKEN-ACCESS-CONTROL` | 4 | `src/app/api/notes/[id]/route.ts:8`, `src/app/api/notes/route.ts:8`, `supabase/migrations/20261201000000_init.sql:3` |
| `BRUTE-FORCE` | 1 | `src/middleware.ts:5` |
| `MISSING-RATE-LIMIT` | 1 | `src/middleware.ts:5` |

---

_Automated report, not a pentest. Certain findings should still be confirmed by someone who knows the code before fixing._
