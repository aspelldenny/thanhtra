# Re-test report after fixes

- **Scanned folder:** `demo-vibe-app`
- **Compared with scan of:** 2026-12-19T08:23:13.170122+00:00 (`5f10b0905206`)
- **Generated:** 2026-12-19T08:23:33.971611+00:00 (`bb0c8ca031da`)

## Summary

| Fixed | Partly fixed | Not fixed | Not enough information | New | Total |
|---|---|---|---|---|---|
| 7 | 0 | 0 | 0 | 0 | 7 |

Fixed: the finding is gone. Partly fixed: the same kind of finding remains in the same file but has changed. Not fixed: unchanged. Not enough information: the code alone cannot settle it (the reason is on each row). New: not present last time.

| ID | Severity | Rule | Location | Status |
|---|---|---|---|---|
| `TT-08c1db` | HIGH | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts:4` | Fixed |
| `TT-13b0d6` | CRITICAL | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx:5` | Fixed |
| `TT-14a7dd` | CRITICAL | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:2` | Fixed |
| `TT-6e5959` | CRITICAL | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | Fixed |
| `TT-804b38` | CRITICAL | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs:1` | Fixed |
| `TT-9200a2` | CRITICAL | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:8` | Fixed |
| `TT-d9222e` | HIGH | `IDOR` | `src/app/api/notes/[id]/route.ts:9` | Fixed |

---

_AI-assisted static security review: deterministic scanner plus an AI reading the code against Thanh Tra's rules. No human security expert reads the code, nothing is attacked on the running app, and this is not a guarantee that the app is secure._
