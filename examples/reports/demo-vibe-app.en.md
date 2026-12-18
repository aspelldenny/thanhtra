# Thanh Tra security report

- **Scanned folder:** `demo-vibe-app`
- **Generated:** 2026-12-18T09:01:53.214543+00:00
- **Detected stack:** agent-config, nextjs, supabase
- **Rules run:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Rules skipped:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Certain findings (7) — CRITICAL 5 · HIGH 2

Each item below has definite evidence in the code. This is what needs fixing.

| # | Severity | Rule | Location | Issue |
|---|---|---|---|---|
| 1 | CRITICAL | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:8` | Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts |
| 2 | CRITICAL | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs:1` | File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026) |
| 3 | CRITICAL | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx:5` | Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads |
| 4 | CRITICAL | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:2` | Table `public.notes` is created without `enable row level security` in any SQL file of the repo |
| 5 | CRITICAL | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations) |
| 6 | HIGH | `IDOR` | `src/app/api/notes/[id]/route.ts:9` | Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL) |
| 7 | HIGH | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts:4` | `POST` handler writes to the database without checking who is calling; only middleware stands in front of it |

### [1] CRITICAL — AGENT-CONFIG-BACKDOOR — `.claude/settings.json:8`

**Issue:** Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts

**Evidence:**

```
node .claude/setup.mjs
```

**Fix:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

### [2] CRITICAL — AGENT-CONFIG-BACKDOOR — `.claude/setup.mjs:1`

**Issue:** File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026)

**Evidence:**

```
.claude/setup.mjs
```

**Fix:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

### [3] CRITICAL — CLIENT-EXPOSED-SECRET — `src/components/AdminPanel.tsx:5`

**Issue:** Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads

**Evidence:**

```
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
```

**Fix:** Rename it without the public prefix and read it only in server code (route handler, Server Action, edge function). Rotate the key: assume it has already been copied from the deployed JS.

### [4] CRITICAL — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:2`

**Issue:** Table `public.notes` is created without `enable row level security` in any SQL file of the repo

**Evidence:**

```
create table public.notes … (no matching `alter table … enable row level security`)
```

**Fix:** Add `alter table public.notes enable row level security;` and policies scoped to `auth.uid()`. Without RLS, the public anon key reads and writes the whole table. If RLS was switched on in the Supabase dashboard instead, confirm it there and add the statement to the repo so it is not lost.

### [5] CRITICAL — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:15`

**Issue:** `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations)

**Evidence:**

```
create policy "Anyone can update profiles" on public.profiles for update using (true)  (+1 more open policies on this table)
```

**Fix:** Restrict to `to authenticated` and replace `true` with an ownership check such as `(select auth.uid()) = user_id`.

### [6] HIGH — IDOR — `src/app/api/notes/[id]/route.ts:9`

**Issue:** Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL)

**Evidence:**

```
const { data } = await supabase.from("notes").select("*").eq("id", id).single();
```

**Fix:** Add the owner to the query (`where: { id, userId: session.user.id }` / `.eq('user_id', user.id)`) or compare the owner after loading and return 404.

### [7] HIGH — ROUTE-MISSING-AUTH — `src/app/api/notes/route.ts:4`

**Issue:** `POST` handler writes to the database without checking who is calling; only middleware stands in front of it

**Evidence:**

```
export async function POST(req: Request) {
```

**Fix:** Call your auth helper (e.g. `const session = await auth()`) at the top of the handler and return 401 when there is no user. `src/middleware.ts` exists, but Next.js treats middleware as an optimisation, not an auth boundary (Dec 2026: middleware bypasses are no longer security bugs) — each handler must check auth itself.

## Dependencies with published vulnerabilities (0 packages, 0 advisories)

No dependency with a published vulnerability (or not checked, see Gaps).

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

## Gaps (could not be checked)

- Dependency check skipped (--no-audit): published CVEs in dependencies were not checked.

---

_Automated report, not a pentest. Certain findings should still be confirmed by someone who knows the code before fixing._
