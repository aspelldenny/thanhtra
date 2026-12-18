# Báo cáo bảo mật Thanh Tra

## Phạm vi

- **Thư mục quét:** `demo-vibe-app`
- **Commit:** `66c40089cc73` (Nhánh `main`)
- **Thời điểm:** 2026-12-18T09:10:24.991989+00:00
- **Số file đã đọc:** 7
- **Stack phát hiện được:** nextjs, supabase
- **Luật đã chạy:** CLIENT-EXPOSED-SECRET, SUPABASE-RLS, ROUTE-MISSING-AUTH, IDOR, AGENT-CONFIG-BACKDOOR, HARDCODED-SECRET
- **Luật bỏ qua:** OUTDATED-DEPENDENCY (no lockfile: dependency versions cannot be checked deterministically)

## Phương pháp

Thanh Tra 1.4.1. Bằng chứng tầng Chắc chắn do checker tất định tạo ra (đọc mã và SQL, không chạy app, không gửi mã nguồn đi đâu; osv-scanner chỉ gửi tên và phiên bản gói tới osv.dev). Công cụ mượn: gitleaks 8.30.1, osv-scanner 2.8.0, semgrep không cài. Tầng Đáng nghi là chỗ khớp từ khoá, chỉ để tham khảo.

- **Người/model đã đọc lại kết quả:** Claude Opus 5.5 (claude-opus-5-5) — read every Certain finding against the code

## Lỗi chắc chắn (0)

Không tìm thấy lỗi chắc chắn nào trong các luật đã chạy.

## Thư viện có lỗi đã công bố (0 gói, 0 mã lỗi)

Không có thư viện nào dính lỗi đã công bố (hoặc chưa kiểm được, xem Khoảng trống).

## Mô hình mối đe doạ

**Bối cảnh khách cung cấp:**

> Personal notes app (demo). Users sign up with email; each user sees only their own notes.
> Sensitive data: note contents (may hold private information) and profile names.
> Hosting: Vercel (Next.js) + Supabase Cloud. Admin tasks run from a small admin panel.

**Tài sản cần bảo vệ**

- Bảng dữ liệu: `public.notes`, `public.profiles`
- Biến môi trường phía server (chỉ tên): không có

**Cửa vào**

- Route handler: 2; Server Action: 0
- File client gọi thẳng Supabase: không có
- File cấu hình agent/editor: không có

**Ranh giới tin cậy**

- Trình duyệt ↔ Supabase: ai có anon key (tức là mọi người) đọc/ghi được những gì RLS cho phép.
- Trình duyệt ↔ route/Server Action: mỗi handler phải tự hỏi ai đang gọi; middleware không phải ranh giới.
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

So với lần quét 2026-12-18T09:10:24.094854+00:00 (`b6f3f681a064`)

| Mã | Luật | Vị trí | Trạng thái |
|---|---|---|---|
| `TT-08c1db` | `ROUTE-MISSING-AUTH` | `src/app/api/notes/route.ts` | Đã sửa |
| `TT-13b0d6` | `CLIENT-EXPOSED-SECRET` | `src/components/AdminPanel.tsx` | Đã sửa |
| `TT-14a7dd` | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql` | Đã sửa |
| `TT-6e5959` | `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql` | Đã sửa |
| `TT-804b38` | `AGENT-CONFIG-BACKDOOR` | `.claude/setup.mjs` | Đã sửa |
| `TT-9200a2` | `AGENT-CONFIG-BACKDOOR` | `.claude/settings.json` | Đã sửa |
| `TT-d9222e` | `IDOR` | `src/app/api/notes/[id]/route.ts` | Đã sửa |

## Phụ lục: chỗ đáng nghi (không tính là lỗi)

Các dòng khớp từ khoá. Phần lớn là bình thường; chỉ nên đọc khi có thời gian. Không đếm vào số lỗi.

| Luật | Vị trí | Vấn đề |
|---|---|---|
| `SUPABASE-RLS` | `supabase/migrations/20261201000000_init.sql:15` | `public.profiles` is readable by anyone (`using (true)`): fine for public content, a leak for anything else |

| Luật | Số chỗ | Ví dụ |
|---|---|---|
| `BROKEN-ACCESS-CONTROL` | 4 | `src/app/api/notes/[id]/route.ts:8`, `src/app/api/notes/route.ts:8`, `supabase/migrations/20261201000000_init.sql:3` |
| `BRUTE-FORCE` | 1 | `src/middleware.ts:5` |
| `MISSING-RATE-LIMIT` | 1 | `src/middleware.ts:5` |

---

_Báo cáo tự động, không thay thế pentest. Lỗi chắc chắn vẫn nên được người hiểu mã xác nhận trước khi sửa._
