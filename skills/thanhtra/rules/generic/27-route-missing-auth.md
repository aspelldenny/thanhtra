---
id: ROUTE-MISSING-AUTH
severity_max: CRITICAL
applies_to: all
stack: [nextjs]
---

# API route / Server Action không kiểm đăng nhập

## Intent

Route handler (`app/**/route.ts`, `pages/api/**`) hoặc **Server Action**
(`'use server'`) đọc/ghi dữ liệu người dùng mà không tự kiểm phiên đăng nhập.

Hai mẫu vibe-code hay gặp:

1. **Chỉ dựa vào `middleware.ts`.** Next.js coi middleware là lớp tối ưu, không
   phải ranh giới bảo mật; từ đợt vá 15/12/2026, việc lách middleware/proxy **không
   còn được tính là lỗ hổng** để vá. Mỗi handler phải tự kiểm.
2. **Server Action như hàm nội bộ.** Thực chất mỗi action export ra là một
   endpoint POST công khai: ai cũng gọi được, không chỉ form của bạn.

Khác `12-broken-access-control` (thiếu kiểm *vai trò*) và `04-idor` (đã đăng nhập
nhưng không kiểm *sở hữu*): rule này là **không kiểm đăng nhập chút nào**.

## Khi nào CRITICAL

- Handler / action xoá, đổi quyền, đổi tiền, đọc dữ liệu riêng của mọi người dùng
  mà không kiểm phiên.

## Khi nào HIGH

- Handler `POST/PUT/PATCH/DELETE` hoặc Server Action ghi database mà không có lời
  gọi kiểm phiên nào (`auth()`, `getServerSession`, `supabase.auth.getUser()`,
  hàm guard của chính repo như `requireUser`).

## Khi nào chỉ là «Đáng nghi» (phụ lục, không đếm)

- `GET` đọc database không kiểm phiên: đúng cho dữ liệu công khai, sai cho dữ
  liệu riêng.

## Khi nào KHÔNG flag

- Endpoint công khai theo bản chất: webhook có kiểm chữ ký (`constructEvent`,
  HMAC), cron có secret, health, sitemap, OG image, đăng nhập/đăng ký/quên mật
  khẩu, waitlist, newsletter.

## Cách reasoning

1. Liệt kê route handler và file `'use server'`.
2. Với mỗi handler ghi dữ liệu: có lời gọi kiểm phiên **trong chính handler**
   (hoặc hàm nó gọi) không? Middleware không tính.
3. Bằng chứng tất định do CLI tìm sẵn nằm ở `certain_findings`. Việc của model:
   xem có lớp bọc (HOF `withAuth(handler)`) mà CLI không nhận ra không.

## Fix recommendation

```ts
export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response("Unauthorized", { status: 401 });
  // … chỉ thao tác trên dữ liệu của session.user.id
}
```

Server Action: gọi `auth()` ở đầu **mỗi** action export.

## Cross-references

- `04-idor`, `12-broken-access-control`, `18-missing-rate-limit`.
