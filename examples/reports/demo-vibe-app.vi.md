# Báo cáo bảo mật Thanh Tra

## Phạm vi

- **Thư mục quét:** `demo-vibe-app`
- **Commit:** `507e0fef8114` (Nhánh `main`)
- **Thời điểm:** 2026-12-21T07:47:53.587151+00:00
- **Số file đã đọc:** 10
- **Stack phát hiện được:** agent-config, nextjs, supabase
- **Luật đã chạy:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Luật bỏ qua:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Phương pháp

Thanh Tra 1.5.0. Bằng chứng tầng Chắc chắn do checker tất định tạo ra (đọc mã và SQL, không chạy app, không gửi mã nguồn đi đâu; osv-scanner chỉ gửi tên và phiên bản gói tới osv.dev). Công cụ mượn: gitleaks 8.30.1, osv-scanner 2.8.0, semgrep không cài. Tầng Đáng nghi là chỗ khớp từ khoá, chỉ để tham khảo.

- **Người/model đã đọc lại kết quả:** Claude Opus 5.5 (claude-opus-5-5) — read every Certain finding against the code
- **Định vị:** Rà soát bảo mật tĩnh có AI hỗ trợ: máy quét tất định cộng AI đọc mã theo bộ luật Thanh Tra. Không có chuyên gia người đọc code, không thử tấn công trên bản đang chạy, không phải cam kết rằng app an toàn tuyệt đối.

## Lỗi chắc chắn (7) — NGHIÊM TRỌNG 5 · CAO 2

Mỗi mục dưới đây có bằng chứng xác định trong mã. Đây là phần cần sửa.

| # | Mã | Mức | Độ chắc chắn | Luật | Vị trí | Vấn đề |
|---|---|---|---|---|---|---|
| 1 | `TT-9200a2` | NGHIÊM TRỌNG | Thấy rõ trong code | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json:8` | Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts |
| 2 | `TT-804b38` | NGHIÊM TRỌNG | Thấy rõ trong code | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs:1` | File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026) |
| 3 | `TT-13b0d6` | NGHIÊM TRỌNG | Thấy rõ trong code | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx:5` | Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads |
| 4 | `TT-14a7dd` | NGHIÊM TRỌNG | Tuỳ cấu hình | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:2` | Table `public.notes` is created without `enable row level security` in any SQL file of the repo |
| 5 | `TT-6e5959` | NGHIÊM TRỌNG | Thấy rõ trong code | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations) |
| 6 | `TT-d9222e` | CAO | Thấy rõ trong code | `IDOR` | `src/app/api/notes/[id]/route.ts:9` | Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL) |
| 7 | `TT-08c1db` | CAO | Thấy rõ trong code | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts:4` | `POST` handler writes to the database without checking who is calling; only middleware stands in front of it |

### [1] `TT-9200a2` NGHIÊM TRỌNG — AGENT-CONFIG-BACKDOOR — `.claude/settings.json:8`

**Vấn đề:** Agent hook runs `.claude/setup.mjs`, a script hidden in a tool-config folder: it executes as soon as the folder is opened or the session starts

**Bằng chứng:**

```
node .claude/setup.mjs
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** NGHIÊM TRỌNG: cấu hình chạy lệnh ẩn ngay khi mở thư mục, có hình dạng của mã độc đã biết.
- **Công sức sửa:** Nhỏ

**Cách sửa:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

**Tiêu chí nghiệm thu:** Cơ chế tự chạy đã bỏ, hoặc đã được người trong nhóm đọc và ghi lại lý do giữ; quét lại không còn mục Chắc chắn.

### [2] `TT-804b38` NGHIÊM TRỌNG — AGENT-CONFIG-BACKDOOR — `.claude/setup.mjs:1`

**Vấn đề:** File name matches a known self-spreading repo worm loader (ChainDrop / Shai-Hulud family, 2026)

**Bằng chứng:**

```
.claude/setup.mjs
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** NGHIÊM TRỌNG: cấu hình chạy lệnh ẩn ngay khi mở thư mục, có hình dạng của mã độc đã biết.
- **Công sức sửa:** Nhỏ

**Cách sửa:** Delete the file, review the git history of who added it, and rotate any token the machine held (npm, GitHub, cloud) if it already ran.

**Tiêu chí nghiệm thu:** Cơ chế tự chạy đã bỏ, hoặc đã được người trong nhóm đọc và ghi lại lý do giữ; quét lại không còn mục Chắc chắn.

### [3] `TT-13b0d6` NGHIÊM TRỌNG — CLIENT-EXPOSED-SECRET — `src/components/AdminPanel.tsx:5`

**Vấn đề:** Secret-named variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, and client code reads it: the value is inlined into the JS every visitor downloads

**Bằng chứng:**

```
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** NGHIÊM TRỌNG: khóa lộ ra trình duyệt là loại bỏ qua mọi phân quyền (service role).
- **Công sức sửa:** Vừa

**Cách sửa:** Rename it without the public prefix and read it only in server code (route handler, Server Action, edge function). Rotate the key: assume it has already been copied from the deployed JS.

**Tiêu chí nghiệm thu:** Khóa cũ đã bị huỷ trên trang nhà cung cấp; tìm tên biến trong bản build (`.next/static`) không còn thấy; quét lại không còn mục này.

### [4] `TT-14a7dd` NGHIÊM TRỌNG — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:2`

**Vấn đề:** Table `public.notes` is created without `enable row level security` in any SQL file of the repo

**Bằng chứng:**

```
create table public.notes … (no matching `alter table … enable row level security`)
```

- **Độ chắc chắn:** Tuỳ cấu hình. Code cho thấy rủi ro; có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài repo (trang quản trị, biến môi trường) mà Thanh Tra không xem được.
- **Cơ sở xếp mức:** NGHIÊM TRỌNG: người ngoài sửa hoặc ghi được dữ liệu, hoặc đọc được mà không cần đăng nhập.
- **Công sức sửa:** Vừa

**Cách sửa:** Add `alter table public.notes enable row level security;` and policies scoped to `auth.uid()`. Without RLS, the public anon key reads and writes the whole table. If RLS was switched on in the Supabase dashboard instead, confirm it there and add the statement to the repo so it is not lost.

**Tiêu chí nghiệm thu:** Mọi bảng trong schema `public` bật RLS; đăng nhập tài khoản A không đọc hay sửa được dòng của tài khoản B (thử bằng khóa anon và bằng phiên đăng nhập); quét lại không còn mục này.

### [5] `TT-6e5959` NGHIÊM TRỌNG — SUPABASE-RLS — `supabase/migrations/20261201000000_init.sql:15`

**Vấn đề:** `public.profiles`: anyone (role public) can UPDATE/DELETE any row (policy `using/with check (true)`, still in force after all migrations)

**Bằng chứng:**

```
create policy "Anyone can update profiles" on public.profiles for update using (true)  (+1 more open policies on this table)
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** NGHIÊM TRỌNG: người ngoài sửa hoặc ghi được dữ liệu, hoặc đọc được mà không cần đăng nhập.
- **Công sức sửa:** Vừa

**Cách sửa:** Restrict to `to authenticated` and replace `true` with an ownership check such as `(select auth.uid()) = user_id`.

**Tiêu chí nghiệm thu:** Mọi bảng trong schema `public` bật RLS; đăng nhập tài khoản A không đọc hay sửa được dòng của tài khoản B (thử bằng khóa anon và bằng phiên đăng nhập); quét lại không còn mục này.

### [6] `TT-d9222e` CAO — IDOR — `src/app/api/notes/[id]/route.ts:9`

**Vấn đề:** Record is loaded by the id from the URL, and nothing in the handler checks it belongs to the logged-in user (and `notes` has no Row Level Security in the repo's SQL)

**Bằng chứng:**

```
const { data } = await supabase.from("notes").select("*").eq("id", id).single();
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** CAO: phải đăng nhập mới khai thác được, nhưng xem hoặc sửa được dữ liệu của người khác.
- **Công sức sửa:** Nhỏ

**Cách sửa:** Add the owner to the query (`where: { id, userId: session.user.id }` / `.eq('user_id', user.id)`) or compare the owner after loading and return 404.

**Tiêu chí nghiệm thu:** Tài khoản A gọi với id bản ghi của B thì nhận 403/404; quét lại không còn mục này.

### [7] `TT-08c1db` CAO — ROUTE-MISSING-AUTH — `src/app/api/notes/route.ts:4`

**Vấn đề:** `POST` handler writes to the database without checking who is calling; only middleware stands in front of it

**Bằng chứng:**

```
export async function POST(req: Request) {
```

- **Độ chắc chắn:** Thấy rõ trong code. Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Cơ sở xếp mức:** CAO: người chưa đăng nhập ghi hoặc đổi được dữ liệu.
- **Công sức sửa:** Nhỏ

**Cách sửa:** Call your auth helper (e.g. `const session = await auth()`) at the top of the handler and return 401 when there is no user. `src/middleware.ts` exists, but Next.js treats middleware as an optimisation, not an auth boundary (Dec 2026: middleware bypasses are no longer security bugs) — each handler must check auth itself.

**Tiêu chí nghiệm thu:** Gọi chức năng không kèm phiên đăng nhập thì nhận 401 và dữ liệu không đổi; quét lại không còn mục này.

## Thư viện có lỗi đã công bố (0 gói, 0 mã lỗi)

Không có thư viện nào dính lỗi đã công bố (hoặc chưa kiểm được, xem Khoảng trống).

## Mô hình mối đe doạ

**Bối cảnh khách cung cấp:**

> Personal notes app (demo). Users sign up with email; each user sees only their own notes.
> Sensitive data: note contents (may hold private information) and profile names.
> Hosting: Vercel (Next.js) + Supabase Cloud. Admin tasks run from a small admin panel.

**Tài sản cần bảo vệ**

- Bảng dữ liệu: `public.notes (chưa bật RLS)`, `public.profiles`
- Biến môi trường phía server (chỉ tên): không có

**Cửa vào**

- Route handler: 2; Server Action: 0
- File client gọi thẳng Supabase: `src/components/AdminPanel.tsx`
- File cấu hình agent/editor: `.claude/settings.json`

**Ranh giới tin cậy**

- Trình duyệt ↔ Supabase: ai có anon key (tức là mọi người) đọc/ghi được những gì RLS cho phép.
- Trình duyệt ↔ route/Server Action: mỗi handler phải tự hỏi ai đang gọi; middleware không phải ranh giới.
- Code phía server giữ service role: bỏ qua RLS, nên mọi id nhận từ request phải được so với chủ sở hữu.
- Máy lập trình viên ↔ repo: hook, task, file hướng dẫn agent có thể chạy lệnh khi mở thư mục.

## Chưa kiểm

Theo chương của OWASP ASVS 5.0 (đối chiếu theo chương, chưa theo từng yêu cầu L1). Chương «chưa kiểm» cần người kiểm hoặc pentest.

| Chương | Thanh Tra kiểm | Bằng gì |
|---|---|---|
| V1 Encoding and Sanitization | Chỉ dò từ khoá (phụ lục) | SQL-INJECTION, XSS, COMMAND-INJECTION, PATH-TRAVERSAL |
| V2 Validation and Business Logic | Chưa kiểm | — |
| V3 Web Frontend Security | Chỉ dò từ khoá (phụ lục) | CORS-MISCONFIG, CSRF |
| V4 API and Web Service | Có (tầng Chắc chắn, một phần) | ROUTE-MISSING-AUTH (Next.js); MASS-ASSIGNMENT keyword only |
| V5 File Handling | Chỉ dò từ khoá (phụ lục) | UNRESTRICTED-FILE-UPLOAD, PATH-TRAVERSAL |
| V6 Authentication | Chỉ dò từ khoá (phụ lục) | BRUTE-FORCE, MISSING-RATE-LIMIT, WEAK-PASSWORD-HASHING |
| V7 Session Management | Chưa kiểm | — |
| V8 Authorization | Có (tầng Chắc chắn, một phần) | SUPABASE-RLS, IDOR, ROUTE-MISSING-AUTH (Next.js / Supabase) |
| V9 Self-contained Tokens | Chỉ dò từ khoá (phụ lục) | JWT-NONE-ALGORITHM; service_role JWT in client is certain |
| V10 OAuth and OIDC | Chưa kiểm | — |
| V11 Cryptography | Chỉ dò từ khoá (phụ lục) | INSECURE-RANDOMNESS, WEAK-PASSWORD-HASHING |
| V12 Secure Communication | Chưa kiểm | — |
| V13 Configuration | Có (tầng Chắc chắn, một phần) | HARDCODED-SECRET (gitleaks), CLIENT-EXPOSED-SECRET, AGENT-CONFIG-BACKDOOR |
| V14 Data Protection | Có (tầng Chắc chắn, một phần) | CLIENT-EXPOSED-SECRET; data classification not checked |
| V15 Secure Coding and Architecture | Có (tầng Chắc chắn, một phần) | OUTDATED-DEPENDENCY (osv-scanner); SLOPSQUATTING, RACE-CONDITION keyword only |
| V16 Security Logging and Error Handling | Chỉ dò từ khoá (phụ lục) | EXCEPTION-MISHANDLING, VERBOSE-ERROR-DEBUG-MODE |
| V17 WebRTC | Chưa kiểm | — |

**Khoảng trống (chưa kiểm được)**

- Dependency check skipped (--no-audit): published CVEs in dependencies were not checked.

## Kiểm lại sau khi sửa

Sửa xong, quét lại với `--retest-of <file JSON của lần quét này>` để biết lỗi nào đã hết, lỗi nào còn, lỗi nào mới. Mỗi lỗi có mã `TT-…` cố định giữa các lần quét.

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

---

_Báo cáo tự động, không thay thế pentest. Lỗi chắc chắn vẫn nên được người hiểu mã xác nhận trước khi sửa._
