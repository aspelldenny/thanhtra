---
id: SUPABASE-RLS
severity_max: CRITICAL
applies_to: all
stack: [supabase]
---

# Supabase Row Level Security tắt hoặc quá rộng

## Intent

App Supabase cho trình duyệt nói chuyện thẳng với database bằng anon key (public
theo thiết kế). Thứ duy nhất đứng giữa anon key và dữ liệu là **Row Level
Security**. Bảng trong schema được expose mà không bật RLS, hoặc có policy cho
qua tất cả, thì ai cầm anon key (tức là ai mở được web) cũng đọc/ghi được cả bảng.

Vibe-code-typical: AI tạo bảng trong migration rồi quên `enable row level
security`; gặp lỗi `42501 permission denied` thì "sửa" bằng `grant … to anon`
hoặc policy `using (true)`, `auth.uid() is null or …`. Từ 30/10/2026 Supabase
không tự grant bảng mới nữa, nên mẫu "grant cho chạy" càng phổ biến.

## Khi nào CRITICAL

- `create table` trong schema được expose (mặc định `public`) mà không có
  `alter table … enable row level security` ở migration nào.
- `alter table … disable row level security`.
- Policy chứa `auth.uid() is null or …`: mọi request chưa đăng nhập đều qua.
- Policy `using (true)` / `with check (true)` cho `insert`/`update`/`delete`/`all`
  mà không giới hạn `to authenticated` (mặc định áp cho cả `anon`).

## Khi nào HIGH

- View trong `public` không có `security_invoker = true`: view chạy bằng quyền
  chủ sở hữu, bỏ qua RLS của bảng gốc.

## Khi nào chỉ là «Đáng nghi» (phụ lục, không đếm)

- Policy `for select using (true)`: đúng cho dữ liệu công khai (danh mục sản phẩm,
  bài viết), sai cho dữ liệu riêng. Cần người hiểu app xác nhận.

## Khi nào KHÔNG flag

- Bảng ở schema không expose: `auth`, `storage`, `private`, `extensions`…
- Policy có `to authenticated` và so `auth.uid()` với cột chủ sở hữu.

## Cách reasoning

1. Đọc mọi file trong `supabase/migrations/` theo thứ tự thời gian.
2. Gom: bảng được tạo, bảng được bật RLS, policy theo bảng, view.
3. Bằng chứng tất định do CLI tìm sẵn nằm ở `certain_findings`. Việc của model:
   xem migration sau có sửa lại không, và với policy `select using (true)` thì bảng
   chứa gì.

## Search patterns (gợi ý)

```
create\s+table
enable\s+row\s+level\s+security
disable\s+row\s+level\s+security
auth\.uid\(\)\s+is\s+null\s+or
using\s*\(\s*true\s*\)
create\s+(or\s+replace\s+)?view
grant\s+.*\s+to\s+(anon|public)
```

## Fix recommendation

```sql
alter table public.notes enable row level security;

create policy "own notes" on public.notes
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create view public.my_notes with (security_invoker = true) as
  select * from public.notes;
```

Chạy Security Advisor trong dashboard Supabase sau khi sửa.

## Cross-references

- `25-client-exposed-secret` (service_role ở client bỏ qua mọi RLS), `04-idor`.
