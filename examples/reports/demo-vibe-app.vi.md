# Báo cáo bảo mật Thanh Tra

- **Thư mục quét:** `demo-vibe-app`
- **Thời điểm:** 2026-12-18T09:01:52.882135+00:00
- **Stack phát hiện được:** agent-config, nextjs, supabase
- **Luật đã chạy:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Luật bỏ qua:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Lỗi chắc chắn (7) — NGHIÊM TRỌNG 5 · CAO 2

Mỗi mục dưới đây có bằng chứng xác định trong mã. Đây là phần cần sửa.

| # | Mức | Luật | Vị trí | Vấn đề |
|---|---|---|---|---|
| 1 | NGHIÊM TRỌNG | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:8` | Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts |
| 2 | NGHIÊM TRỌNG | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs:1` | File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026) |
| 3 | NGHIÊM TRỌNG | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx:5` | Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads |
| 4 | NGHIÊM TRỌNG | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:2` | Table `public.notes` is created without `enable row level security` in any SQL file of the repo |
| 5 | NGHIÊM TRỌNG | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations) |
| 6 | CAO | `IDOR` | `src/app/api/notes/[id]/route.ts:9` | Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL) |
| 7 | CAO | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts:4` | `POST` handler writes to the database without checking who is calling; only middleware stands in front of it |

### [1] NGHIÊM TRỌNG — AGENT-CONFIG-BACKDOOR — `.claude/settings.json:8`

**Vấn đề:** Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts

**Bằng chứng:**

```
node .claude/setup.mjs
```

**Cách sửa:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

### [2] NGHIÊM TRỌNG — AGENT-CONFIG-BACKDOOR — `.claude/setup.mjs:1`

**Vấn đề:** File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026)

**Bằng chứng:**

```
.claude/setup.mjs
```

**Cách sửa:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

### [3] NGHIÊM TRỌNG — CLIENT-EXPOSED-SECRET — `src/components/AdminPanel.tsx:5`

**Vấn đề:** Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads

**Bằng chứng:**

```
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
```

**Cách sửa:** Rename it without the public prefix and read it only in server code (route handler, Server Action, edge function). Rotate the key: assume it has already been copied from the deployed JS.

### [4] NGHIÊM TRỌNG — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:2`

**Vấn đề:** Table `public.notes` is created without `enable row level security` in any SQL file of the repo

**Bằng chứng:**

```
create table public.notes … (no matching `alter table … enable row level security`)
```

**Cách sửa:** Add `alter table public.notes enable row level security;` and policies scoped to `auth.uid()`. Without RLS, the public anon key reads and writes the whole table. If RLS was switched on in the Supabase dashboard instead, confirm it there and add the statement to the repo so it is not lost.

### [5] NGHIÊM TRỌNG — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:15`

**Vấn đề:** `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations)

**Bằng chứng:**

```
create policy "Anyone can update profiles" on public.profiles for update using (true)  (+1 more open policies on this table)
```

**Cách sửa:** Restrict to `to authenticated` and replace `true` with an ownership check such as `(select auth.uid()) = user_id`.

### [6] CAO — IDOR — `src/app/api/notes/[id]/route.ts:9`

**Vấn đề:** Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL)

**Bằng chứng:**

```
const { data } = await supabase.from("notes").select("*").eq("id", id).single();
```

**Cách sửa:** Add the owner to the query (`where: { id, userId: session.user.id }` / `.eq('user_id', user.id)`) or compare the owner after loading and return 404.

### [7] CAO — ROUTE-MISSING-AUTH — `src/app/api/notes/route.ts:4`

**Vấn đề:** `POST` handler writes to the database without checking who is calling; only middleware stands in front of it

**Bằng chứng:**

```
export async function POST(req: Request) {
```

**Cách sửa:** Call your auth helper (e.g. `const session = await auth()`) at the top of the handler and return 401 when there is no user. `src/middleware.ts` exists, but Next.js treats middleware as an optimisation, not an auth boundary (Dec 2026: middleware bypasses are no longer security bugs) — each handler must check auth itself.

## Thư viện có lỗi đã công bố (0 gói, 0 mã lỗi)

Không có thư viện nào dính lỗi đã công bố (hoặc chưa kiểm được, xem Khoảng trống).

## Phụ lục: chỗ đáng nghi (không tính là lỗi)

Các dòng khớp từ khoá. Phần lớn là bình thường; chỉ nên đọc khi có thời gian. Không đếm vào số lỗi.

| Luật | Vị trí | Vấn đề |
|---|---|---|
| `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:1` | Config that runs commands when the folder is opened or trusted (review once) |

| Luật | Số chỗ | Ví dụ |
|---|---|---|
| `BROKEN-ACCESS-CONTROL` | 5 | `src/app/api/notes/route.ts:5`, `src/app/api/notes/route.ts:7`, `src/components/AdminPanel.tsx:5` |
| `BRUTE-FORCE` | 1 | `src/middleware.ts:5` |
| `MISSING-RATE-LIMIT` | 1 | `src/middleware.ts:5` |

## Khoảng trống (chưa kiểm được)

- Dependency check skipped (--no-audit): published CVEs in dependencies were not checked.

---

_Báo cáo tự động, không thay thế pentest. Lỗi chắc chắn vẫn nên được người hiểu mã xác nhận trước khi sửa._
