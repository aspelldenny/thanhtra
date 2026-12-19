# Báo cáo bảo mật cho chủ app

- **App:** demo-vibe-app
- **Ngày kiểm:** 2026-12-19
- **Bản đã kiểm:** `2f702dedfd2d`

## Kết luận

**Chưa nên ra mắt** khi còn lỗi Nghiêm trọng hoặc Cao chưa sửa: các lỗi này để người ngoài xem hoặc đổi dữ liệu không phải của họ, hoặc dùng khóa của app.

Một số lỗi ghi «Tuỳ cấu hình»: cần chủ app hoặc lập trình viên xem trang quản trị để biết lỗi có thật hay không.

| Mức | Số lỗi |
|---|---:|
| 🔴 Nghiêm trọng | 5 |
| 🟠 Cao | 2 |
| 🟡 Trung bình | 0 |
| ⚪ Thấp | 0 |

**Việc làm trước:**

1. Cấu hình tự chạy lệnh trên máy lập trình viên: Xoá cơ chế tự chạy nếu không thật cần; nếu cần thì giữ ngắn, đọc kỹ mỗi lần có thay đổi.
2. Khóa bí mật bị đưa ra trình duyệt: Đổi khóa mới và huỷ khóa cũ (coi như đã bị lấy).
3. Bảng dữ liệu chưa được khóa theo từng người dùng: Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình».

## 🔴 Nghiêm trọng

### Cấu hình tự chạy lệnh trên máy lập trình viên (ở 2 chỗ)

- **Độ chắc chắn:** Thấy rõ trong code
- **Công sức:** Nhỏ

**Hậu quả:** Khi lập trình viên mở thư mục hoặc cài thư viện, một đoạn lệnh trong repo tự chạy trên máy họ. Nếu đoạn đó bị thay bằng mã độc, máy và các khóa trên máy có thể bị lấy.

**Việc cần sửa:** Xoá cơ chế tự chạy nếu không thật cần; nếu cần thì giữ ngắn, đọc kỹ mỗi lần có thay đổi.

_Mã để tra trong bản kỹ thuật (B): `TT-9200a2`, `TT-804b38`_

### Khóa bí mật bị đưa ra trình duyệt (ở 1 chỗ)

- **Độ chắc chắn:** Thấy rõ trong code
- **Công sức:** Vừa

**Hậu quả:** Ai mở web cũng lấy được khóa này bằng công cụ có sẵn trong trình duyệt, rồi dùng nó dưới danh nghĩa app. Nếu là khóa quản trị cơ sở dữ liệu thì người đó đọc, sửa, xoá được dữ liệu mà không cần đăng nhập.

**Việc cần sửa:** Đổi khóa mới và huỷ khóa cũ (coi như đã bị lấy). Chuyển phần dùng khóa này về máy chủ; trình duyệt chỉ gọi máy chủ.

_Mã để tra trong bản kỹ thuật (B): `TT-13b0d6`_

### Bảng dữ liệu chưa được khóa theo từng người dùng (ở 1 chỗ)

- **Độ chắc chắn:** Thấy rõ trong code
- **Công sức:** Vừa

**Hậu quả:** Supabase cho phép đọc thẳng dữ liệu bằng khóa công khai của app. Bảng không có khóa từng dòng, hoặc có khóa nhưng mở cho mọi người, thì người khác đọc (và có thể sửa) được dữ liệu không phải của mình.

**Việc cần sửa:** Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình». Thử bằng hai tài khoản khác nhau.

_Mã để tra trong bản kỹ thuật (B): `TT-6e5959`_

### Bảng dữ liệu chưa được khóa theo từng người dùng (tuỳ cấu hình) (ở 1 chỗ)

- **Độ chắc chắn:** Tuỳ cấu hình
- **Công sức:** Vừa

**Hậu quả:** Supabase cho phép đọc thẳng dữ liệu bằng khóa công khai của app. Bảng không có khóa từng dòng, hoặc có khóa nhưng mở cho mọi người, thì người khác đọc (và có thể sửa) được dữ liệu không phải của mình.

**Việc cần sửa:** Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình». Thử bằng hai tài khoản khác nhau.

_Mã để tra trong bản kỹ thuật (B): `TT-14a7dd`_

## 🟠 Cao

### Xem hoặc sửa được dữ liệu của người khác (ở 1 chỗ)

- **Độ chắc chắn:** Thấy rõ trong code
- **Công sức:** Nhỏ

**Hậu quả:** Người đã đăng nhập đổi số thứ tự trong yêu cầu là xem hoặc sửa được bản ghi của người khác.

**Việc cần sửa:** Trước khi trả hoặc sửa dữ liệu, so chủ của bản ghi với người đang đăng nhập.

_Mã để tra trong bản kỹ thuật (B): `TT-d9222e`_

### Chức năng thay đổi dữ liệu không hỏi ai đang dùng (ở 1 chỗ)

- **Độ chắc chắn:** Thấy rõ trong code
- **Công sức:** Nhỏ

**Hậu quả:** Người chưa đăng nhập gọi thẳng được chức năng này để ghi hoặc đổi dữ liệu.

**Việc cần sửa:** Bắt đăng nhập ngay trong chức năng đó (không chỉ dựa vào lớp chặn chung), rồi kiểm người dùng có quyền với dữ liệu đó không.

_Mã để tra trong bản kỹ thuật (B): `TT-08c1db`_

## Phạm vi và giới hạn

- Rà soát bảo mật tĩnh có AI hỗ trợ: máy quét tất định cộng AI đọc mã theo bộ luật Thanh Tra. Không có chuyên gia người đọc code, không thử tấn công trên bản đang chạy, không phải cam kết rằng app an toàn tuyệt đối.
- Đã kiểm: mã nguồn ở bản ghi trên, gồm cấu hình và file SQL trong repo.
- Chưa kiểm: cài đặt trên trang quản trị (Supabase, Vercel…), app đang chạy thật, và các phần: kiểm tra dữ liệu nhập và logic nghiệp vụ, quản lý phiên đăng nhập, đăng nhập qua bên thứ ba (OAuth), mã hoá đường truyền, gọi video (WebRTC).
- Sửa xong, gửi lại bản mới: Thanh Tra so với lần này và ghi từng lỗi là đã sửa, sửa một phần, chưa sửa, hay mới (bản C).

**Độ chắc chắn nghĩa là:**

- **Thấy rõ trong code:** Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Tuỳ cấu hình:** Code cho thấy rủi ro; có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài repo (trang quản trị, biến môi trường) mà Thanh Tra không xem được.
- **Cần chủ app xác nhận:** Có dấu hiệu, nhưng chỉ chủ app biết được là thật hay không (khóa còn dùng không, chức năng có chủ đích không).
- **Khuyến nghị:** Không phải lỗ hổng: thói quen nên đổi để giảm rủi ro về sau. Không tính vào số lỗi.
