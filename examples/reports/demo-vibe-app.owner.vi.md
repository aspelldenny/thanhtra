# Báo cáo bảo mật cho chủ app: demo-vibe-app

*Bản A, dành cho chủ app không cần biết code. Bản kỹ thuật cho lập trình viên là bản B, tra theo mã `TT-…`.*

- **Ngày kiểm:** 2026-12-21
- **Cách kiểm:** Rà soát bảo mật tĩnh có AI hỗ trợ: máy quét tất định cộng AI đọc mã theo bộ luật Thanh Tra. Không có chuyên gia người đọc code, không thử tấn công trên bản đang chạy, không phải cam kết rằng app an toàn tuyệt đối.

Cách đếm: **7 mục kỹ thuật, gộp thành 6 nhóm vấn đề.** Bản A đếm theo nhóm; bản B liệt kê từng mục.

## Kết luận

**Chưa nên ra mắt** khi còn các nhóm Nghiêm trọng hoặc Cao bên dưới.

**1 vấn đề phụ thuộc cấu hình, trong đó 1 nghiêm trọng.** Có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài code (trang quản trị, biến môi trường, các bản đã build); lập trình viên cần xem để chốt.

**Theo mức nặng (số nhóm)**

| Mức | Số nhóm |
|---|---:|
| 🔴 Nghiêm trọng | 4 |
| 🟠 Cao | 2 |
| 🟡 Trung bình | 0 |
| ⚪ Thấp | 0 |

**Theo độ chắc chắn (số nhóm)**

| Độ chắc chắn | Số nhóm |
|---|---:|
| Thấy rõ trong code | 5 |
| Tuỳ cấu hình | 1 |
| Cần chủ app xác nhận | 0 |

**Ba việc làm trước:**

1. Cấu hình tự chạy lệnh trên máy lập trình viên.
2. Khóa bí mật bị đưa ra trình duyệt.
3. Bảng dữ liệu chưa được khóa theo từng người dùng (thấy rõ trong code).

**Đọc độ chắc chắn và công sức:**

- **Thấy rõ trong code:** Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.
- **Tuỳ cấu hình:** Code cho thấy rủi ro; có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài repo (trang quản trị, biến môi trường) mà Thanh Tra không xem được.
- Công sức Nhỏ / Vừa / Lớn là ước lượng tương đối cho lập trình viên, không phải hẹn ngày xong. Giải thích đầy đủ từng mục nằm ở bản B.

---

## 🔴 Nghiêm trọng

### 1. Cấu hình tự chạy lệnh trên máy lập trình viên
*Độ chắc chắn: Thấy rõ trong code · Công sức: Nhỏ · Mã: TT-9200a2, TT-804b38*

**Hậu quả:** Khi lập trình viên mở thư mục hoặc cài thư viện, một đoạn lệnh trong repo tự chạy trên máy họ. Nếu đoạn đó bị thay bằng mã độc, máy và các khóa trên máy có thể bị lấy.

**Việc cần sửa:** Xoá cơ chế tự chạy nếu không thật cần; nếu cần thì giữ ngắn, đọc kỹ mỗi lần có thay đổi.

### 2. Khóa bí mật bị đưa ra trình duyệt
*Độ chắc chắn: Thấy rõ trong code · Công sức: Vừa · Mã: TT-13b0d6*

**Hậu quả:** Ai mở web cũng lấy được khóa này bằng công cụ có sẵn trong trình duyệt, rồi dùng nó dưới danh nghĩa app. Nếu là khóa quản trị cơ sở dữ liệu thì người đó đọc, sửa, xoá được dữ liệu mà không cần đăng nhập.

**Việc cần sửa:** Đổi khóa mới và huỷ khóa cũ (coi như đã bị lấy). Chuyển phần dùng khóa này về máy chủ; trình duyệt chỉ gọi máy chủ.

### 3. Bảng dữ liệu chưa được khóa theo từng người dùng (thấy rõ trong code)
*Độ chắc chắn: Thấy rõ trong code · Công sức: Vừa · Mã: TT-6e5959*

**Hậu quả:** Supabase cho phép đọc thẳng dữ liệu bằng khóa công khai của app. Bảng không có khóa từng dòng, hoặc có khóa nhưng mở cho mọi người, thì người khác đọc (và có thể sửa) được dữ liệu không phải của mình.

**Việc cần sửa:** Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình». Thử bằng hai tài khoản khác nhau.

### 4. Bảng dữ liệu chưa được khóa theo từng người dùng (tuỳ cấu hình)
*Độ chắc chắn: Tuỳ cấu hình · Công sức: Vừa · Mã: TT-14a7dd*

**Hậu quả:** Supabase cho phép đọc thẳng dữ liệu bằng khóa công khai của app. Bảng không có khóa từng dòng, hoặc có khóa nhưng mở cho mọi người, thì người khác đọc (và có thể sửa) được dữ liệu không phải của mình.

**Việc cần sửa:** Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình». Thử bằng hai tài khoản khác nhau.

---

## 🟠 Cao

### 5. Xem hoặc sửa được dữ liệu của người khác
*Độ chắc chắn: Thấy rõ trong code · Công sức: Nhỏ · Mã: TT-d9222e*

**Hậu quả:** Người đã đăng nhập đổi số thứ tự trong yêu cầu là xem hoặc sửa được bản ghi của người khác.

**Việc cần sửa:** Trước khi trả hoặc sửa dữ liệu, so chủ của bản ghi với người đang đăng nhập.

### 6. Chức năng thay đổi dữ liệu không hỏi ai đang dùng
*Độ chắc chắn: Thấy rõ trong code · Công sức: Nhỏ · Mã: TT-08c1db*

**Hậu quả:** Người chưa đăng nhập gọi thẳng được chức năng này để ghi hoặc đổi dữ liệu.

**Việc cần sửa:** Bắt đăng nhập ngay trong chức năng đó (không chỉ dựa vào lớp chặn chung), rồi kiểm người dùng có quyền với dữ liệu đó không.

---

## Phạm vi và giới hạn

- **Commit đã kiểm:** `507e0fef8114` · **Phiên bản Thanh Tra:** 1.5.0
- File trong phạm vi: 10; đã xử lý: 10
- **Bước chưa làm:** AI đọc mã theo luật (skill /thanhtra); Duyệt lại từng mục
- **Chưa kiểm:** Validation and Business Logic; Session Management; OAuth and OIDC; Secure Communication; WebRTC
