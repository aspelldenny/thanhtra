---
id: CLIENT-EXPOSED-SECRET
severity_max: CRITICAL
applies_to: all
stack: [nextjs, vite, create-react-app, expo]
---

# Client-Exposed Secret

## Intent

Key bí mật bị **build vào JavaScript gửi cho trình duyệt**. Khác `HARDCODED-SECRET`
(key nằm trong repo): ở đây key có thể nằm an toàn trong dashboard của host, nhưng
vì tên biến mang tiền tố public (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`,
`EXPO_PUBLIC_`, `PUBLIC_`), bundler nhúng giá trị vào file JS mà mọi khách truy cập
tải về. Quét repo không thấy key, mở DevTools thì thấy.

Vibe-code-typical: AI gặp lỗi "biến môi trường undefined ở client" và sửa bằng
cách thêm tiền tố public, hoặc gọi thẳng OpenAI/Anthropic từ component với
`dangerouslyAllowBrowser: true` cho chạy được ngay.

## Khi nào CRITICAL

- Biến tiền tố public mang tên secret (`SERVICE_ROLE`, `SECRET`, `PRIVATE`,
  `PASSWORD`, `OPENAI`, `ANTHROPIC`, `GEMINI`, `STRIPE_SK`, `DATABASE_URL`…)
  **và** code client đọc nó.
- Key `service_role` của Supabase (JWT giải ra `"role":"service_role"`) trong file
  client (`'use client'`, `public/`, component trong `src/` của Vite/CRA/Expo):
  key này bỏ qua mọi RLS.
- SDK LLM khởi tạo với `dangerouslyAllowBrowser: true`.

## Khi nào HIGH

- Biến tiền tố public mang tên secret mới chỉ được khai báo (`.env.example`,
  `.env.local`), chưa thấy code client đọc: chỉ cần một dòng client đọc là lộ.
- SDK LLM (`openai`, `@anthropic-ai/sdk`…) import trong file `'use client'`.

## Khi nào KHÔNG flag

- Key public theo thiết kế: Supabase **anon** key, Firebase web `apiKey`, Stripe
  **publishable** key (`pk_`), Mapbox public token (`pk.`), Sentry DSN.
  Bảo mật của chúng nằm ở RLS / Security Rules / domain allowlist, không ở việc giấu.
- Biến không tiền tố public đọc trong route handler / Server Action / edge function.

## Cách reasoning

1. Liệt kê biến tiền tố public trong `.env*`, `next.config.*`, `vite.config.*`, code.
2. Với biến mang tên secret: có file client nào đọc không? (`'use client'`,
   component, hook, `src/` của Vite).
3. Với chuỗi `eyJ…` (JWT): giải phần giữa (base64url), xem `role`.
4. Bằng chứng tất định do CLI tìm sẵn nằm ở `certain_findings` (tầng Chắc chắn);
   chỉ cần xác nhận file thật sự chạy ở client.

## Search patterns (gợi ý)

```
(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|GEMINI|DATABASE_URL)
dangerouslyAllowBrowser\s*:\s*true
eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.
```

## Fix recommendation

1. **Xoay key ngay**: giả định nó đã bị chép từ file JS đã deploy.
2. Bỏ tiền tố public, chỉ đọc biến trong code server.
3. Client gọi endpoint của chính app; endpoint gọi LLM / dùng service_role, có kiểm
   đăng nhập và giới hạn số lần gọi.
4. Supabase ở client chỉ dùng anon key + RLS.

## Cross-references

- `01-hardcoded-secret` (key nằm trong repo), `26-supabase-rls` (anon key an toàn
  chỉ khi RLS đúng), `18-missing-rate-limit` (endpoint LLM thay thế).
