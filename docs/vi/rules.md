# 28 Rule bảo mật của Thanh Tra

Tổng quan ngắn gọn từng rule với ví dụ unsafe/safe. Để đọc đầy đủ reasoning, search pattern và edge case, mở file rule tương ứng trong [`skills/thanhtra/rules/generic/`](../../skills/thanhtra/rules/generic/).

> **Ký hiệu:**
> - **Severity max** — mức cao nhất một finding của rule này có thể đạt
> - **Applies to** — `all` = mọi ngôn ngữ; có specialization riêng nếu liệt kê thêm `go`, `php`, `typescript` (gộp cả `.js/.jsx/.ts/.tsx`), `python` (`.py/.pyw`)

---

## Mục lục nhanh

| # | Rule ID | Severity max | Specialization |
|---|---|---|---|
| 1 | [HARDCODED-SECRET](#rule-1--hardcoded-secret) | CRITICAL | — |
| 2 | [SQL-INJECTION](#rule-2--sql-injection) | CRITICAL | go, php, typescript, python |
| 3 | [XSS](#rule-3--xss) | HIGH | typescript, python |
| 4 | [IDOR](#rule-4--idor) | HIGH | — |
| 5 | [SLOPSQUATTING](#rule-5--slopsquatting) | CRITICAL | — |
| 6 | [BRUTE-FORCE](#rule-6--brute-force) | HIGH | — |
| 7 | [MASS-ASSIGNMENT](#rule-7--mass-assignment) | CRITICAL | typescript, python |
| 8 | [INSECURE-DESERIALIZATION](#rule-8--insecure-deserialization) | CRITICAL | go, php, typescript, python |
| 9 | [SSRF](#rule-9--ssrf) | HIGH | go, typescript, python |
| 10 | [PATH-TRAVERSAL](#rule-10--path-traversal) | HIGH | — |
| 11 | [CSRF](#rule-11--csrf) | HIGH | php, typescript, python |
| 12 | [BROKEN-ACCESS-CONTROL](#rule-12--broken-access-control) | CRITICAL | — |
| 13 | [WEAK-PASSWORD-HASHING](#rule-13--weak-password-hashing) | CRITICAL | — |
| 14 | [JWT-NONE-ALGORITHM](#rule-14--jwt-none-algorithm) | CRITICAL | typescript, python |
| 15 | [CORS-MISCONFIG](#rule-15--cors-misconfig) | HIGH | typescript, python |
| 16 | [UNRESTRICTED-FILE-UPLOAD](#rule-16--unrestricted-file-upload) | CRITICAL | — |
| 17 | [VERBOSE-ERROR-DEBUG-MODE](#rule-17--verbose-error-debug-mode) | HIGH | go, php, typescript, python |
| 18 | [MISSING-RATE-LIMIT](#rule-18--missing-rate-limit) | HIGH | — |
| 19 | [RACE-CONDITION](#rule-19--race-condition) | HIGH | — |
| 20 | [OUTDATED-DEPENDENCY](#rule-20--outdated-dependency) | HIGH | — |
| 21 | [COMMAND-INJECTION](#rule-21--command-injection) | CRITICAL | go, php, typescript, python |
| 22 | [PROMPT-INJECTION](#rule-22--prompt-injection) | HIGH | — |
| 23 | [EXCEPTION-MISHANDLING](#rule-23--exception-mishandling) | HIGH | — |
| 24 | [INSECURE-RANDOMNESS](#rule-24--insecure-randomness) | HIGH | — |
| 25 | [CLIENT-EXPOSED-SECRET](#rule-25--client-exposed-secret-nghiêm-trọng) | CRITICAL | vibe-app |
| 26 | [SUPABASE-RLS](#rule-26--supabase-rls-nghiêm-trọng) | CRITICAL | vibe-app |
| 27 | [ROUTE-MISSING-AUTH](#rule-27--route-missing-auth-nghiêm-trọng) | CRITICAL | vibe-app |
| 28 | [AGENT-CONFIG-BACKDOOR](#rule-28--agent-config-backdoor-nghiêm-trọng) | CRITICAL | vibe-app |

---

### Rule 1 — HARDCODED-SECRET

**Severity max:** CRITICAL
**Applies to:** all

API key, password DB, JWT secret, Stripe/AWS/OpenAI key viết thẳng trong code và commit lên Git. Một khi đã push lên public repo, secret coi như rò rỉ vĩnh viễn — phải xoay key, không phải chỉ xóa file.

**Unsafe (JavaScript):**
```javascript
const stripe = require('stripe')('sk_live_EXAMPLE_REAL_KEY_GOES_HERE');
```

**Safe:**
```javascript
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
// .env không commit, .env.example chứa key giả
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/01-hardcoded-secret.md)

---

### Rule 2 — SQL-INJECTION

**Severity max:** CRITICAL
**Applies to:** all (+ go, php)

User input ghép trực tiếp vào câu SQL bằng concatenation hoặc f-string. Hacker chèn `' OR 1=1--` là dump cả DB. Chỉ parameterized query mới an toàn.

**Unsafe (Python):**
```python
user_id = request.args.get('id')
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
```

**Safe:**
```python
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/02-sql-injection.md)

---

### Rule 3 — XSS

**Severity max:** HIGH
**Applies to:** all (+ php)

Render user input ra HTML mà không escape. Hacker chèn `<script>` đánh cắp cookie / session. Framework hiện đại (React, Vue) auto-escape — chỉ nguy hiểm khi dùng `dangerouslySetInnerHTML` / `v-html` / `innerHTML`.

**Unsafe (React):**
```jsx
<div dangerouslySetInnerHTML={{__html: userBio}} />
```

**Safe:**
```jsx
<div>{userBio}</div>
// hoặc sanitize trước với DOMPurify
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/03-xss.md)

---

### Rule 4 — IDOR

**Severity max:** HIGH
**Applies to:** all

Insecure Direct Object Reference — endpoint trả về object theo ID URL nhưng không check ownership. User A đổi `?id=1` thành `?id=2` xem được đơn hàng của user B.

**Unsafe (Express):**
```javascript
app.get('/orders/:id', async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);  // KHÔNG check order.userId === req.user.id
});
```

**Safe:**
```javascript
app.get('/orders/:id', async (req, res) => {
  const order = await Order.findOne({_id: req.params.id, userId: req.user.id});
  if (!order) return res.status(404).end();
  res.json(order);
});
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/04-idor.md)

---

### Rule 5 — SLOPSQUATTING

**Severity max:** CRITICAL
**Applies to:** all

AI hallucinate tên package không tồn tại (ví dụ `requests-fast`, `react-utils-helper`). Attacker thấy code mẫu → đăng ký package đó trên npm/PyPI kèm malware. Code AI sinh ra chạy `npm install` là dính.

**Unsafe (package.json AI sinh):**
```json
"dependencies": {
  "react-form-validator-easy": "^1.0.0",  // tên này KHÔNG có thật
  "auth-helper-jwt-pro": "^2.1.0"
}
```

**Safe:**
- Verify từng dep trên npm/PyPI registry trước install
- Dùng `npm view <name>` để check tồn tại + maintainer reputation
- Pin version cụ thể, audit bằng `npm audit`

[Đầy đủ →](../../skills/thanhtra/rules/generic/05-slopsquatting.md)

---

### Rule 6 — BRUTE-FORCE

**Severity max:** HIGH
**Applies to:** all

Endpoint login/OTP/reset password không có rate limit hoặc account lockout. Hacker brute-force password thông dụng cả ngày không bị chặn.

**Unsafe (Flask):**
```python
@app.route('/login', methods=['POST'])
def login():
    user = User.query.filter_by(email=request.form['email']).first()
    if user and check_password(user, request.form['password']):
        return login_success()
    return 'Invalid', 401  # không limit, không lock
```

**Safe:**
```python
@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    # ... + lock account sau 5 lần fail liên tiếp
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/06-brute-force.md)

---

### Rule 7 — MASS-ASSIGNMENT

**Severity max:** CRITICAL
**Applies to:** all

Endpoint update user dùng `User.update(req.body)` — attacker thêm `{"is_admin": true}` vào request body là tự promote thành admin. Phải whitelist field cho phép update.

**Unsafe (Express + Mongoose):**
```javascript
app.patch('/users/me', async (req, res) => {
  await User.findByIdAndUpdate(req.user.id, req.body);  // body có thể chứa is_admin
});
```

**Safe:**
```javascript
const { name, bio } = req.body;  // whitelist
await User.findByIdAndUpdate(req.user.id, { name, bio });
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/07-mass-assignment.md)

---

### Rule 8 — INSECURE-DESERIALIZATION

**Severity max:** CRITICAL
**Applies to:** all (+ php)

`pickle.loads()`, `yaml.load()` (không `SafeLoader`), `unserialize()` của PHP với user input → RCE. Deserialize có thể trigger object construction → execute arbitrary code.

**Unsafe (Python):**
```python
import pickle
session_data = pickle.loads(request.cookies.get('session'))
```

**Safe:**
```python
import json
session_data = json.loads(request.cookies.get('session'))
# Hoặc dùng signed cookies (Flask: itsdangerous)
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/08-insecure-deserialization.md)

---

### Rule 9 — SSRF

**Severity max:** HIGH
**Applies to:** all (+ go)

Server-Side Request Forgery — server fetch URL do user nhập. Hacker nhập `http://169.254.169.254/...` (AWS metadata) hoặc `http://localhost:8500/...` (internal services) để lấy credentials.

**Unsafe (Node.js):**
```javascript
app.post('/preview', async (req, res) => {
  const html = await fetch(req.body.url).then(r => r.text());
  res.send(html);
});
```

**Safe:**
```javascript
const ALLOWED_HOSTS = ['example.com', 'cdn.example.com'];
const url = new URL(req.body.url);
if (!ALLOWED_HOSTS.includes(url.hostname)) {
  return res.status(400).send('Host not allowed');
}
// + block private IP ranges (169.254.*, 127.*, 10.*)
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/09-ssrf.md)

---

### Rule 10 — PATH-TRAVERSAL

**Severity max:** HIGH
**Applies to:** all

`fs.readFile(req.params.filename)` — user truyền `../../etc/passwd` là đọc được file ngoài thư mục public.

**Unsafe (Express):**
```javascript
app.get('/files/:name', (req, res) => {
  res.sendFile(`/var/www/uploads/${req.params.name}`);
});
```

**Safe:**
```javascript
const path = require('path');
const requested = path.resolve('/var/www/uploads', req.params.name);
if (!requested.startsWith('/var/www/uploads/')) {
  return res.status(403).end();
}
res.sendFile(requested);
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/10-path-traversal.md)

---

### Rule 11 — CSRF

**Severity max:** HIGH
**Applies to:** all (+ php)

Endpoint thay đổi state (POST/PUT/DELETE) không kiểm tra CSRF token. Trang web độc tạo form auto-submit → trình duyệt user gửi request kèm cookie session → server tưởng là legit.

**Unsafe (Express):**
```javascript
app.post('/transfer', (req, res) => {
  // chỉ check session cookie, không check CSRF token
  doTransfer(req.user.id, req.body.to, req.body.amount);
});
```

**Safe:**
```javascript
const csrf = require('csurf');
app.use(csrf({ cookie: true }));
app.post('/transfer', (req, res) => {
  // csurf tự verify token trong header X-CSRF-Token
  doTransfer(...);
});
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/11-csrf.md)

---

### Rule 12 — BROKEN-ACCESS-CONTROL

**Severity max:** CRITICAL
**Applies to:** all

Frontend ẩn nút "Delete user" cho non-admin, nhưng endpoint `DELETE /users/:id` ở backend không check role. User thường gọi thẳng API là xóa được.

**Unsafe (Flask):**
```python
@app.route('/admin/users/<id>', methods=['DELETE'])
@login_required  # chỉ check login, không check admin
def delete_user(id):
    User.query.get(id).delete()
```

**Safe:**
```python
@app.route('/admin/users/<id>', methods=['DELETE'])
@login_required
@admin_required
def delete_user(id):
    User.query.get(id).delete()
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/12-broken-access-control.md)

---

### Rule 13 — WEAK-PASSWORD-HASHING

**Severity max:** CRITICAL
**Applies to:** all (+ php)

Lưu password bằng MD5, SHA1, SHA256 thuần, hoặc plain text. Crack được trong vài phút khi DB rò rỉ. Phải dùng bcrypt / argon2 / scrypt.

**Unsafe (PHP):**
```php
$hash = md5($_POST['password']);
```

**Safe:**
```php
$hash = password_hash($_POST['password'], PASSWORD_BCRYPT);
// Verify: password_verify($input, $hash)
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/13-weak-password-hashing.md)

---

### Rule 14 — JWT-NONE-ALGORITHM

**Severity max:** CRITICAL
**Applies to:** all

JWT verify chấp nhận `alg=none` (không signature), hoặc secret là chuỗi yếu (`'secret'`, `'changeme'`). Hacker tự forge token admin.

**Unsafe (Node.js):**
```javascript
const decoded = jwt.verify(token, 'secret');  // weak secret
// hoặc
const decoded = jwt.verify(token, key, { algorithms: ['HS256', 'none'] });
```

**Safe:**
```javascript
const decoded = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256']  // KHÔNG có 'none'
});
// JWT_SECRET phải là random 32+ bytes
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/14-jwt-none-algorithm.md)

---

### Rule 15 — CORS-MISCONFIG

**Severity max:** HIGH
**Applies to:** all

`Access-Control-Allow-Origin: *` kết hợp `Allow-Credentials: true` — hoặc reflect Origin header không validate. Trang web độc đọc được response API có cookie của user.

**Unsafe (Express):**
```javascript
app.use(cors({ origin: true, credentials: true }));  // reflect mọi origin
```

**Safe:**
```javascript
const ALLOWED = ['https://app.example.com'];
app.use(cors({
  origin: (origin, cb) => cb(null, ALLOWED.includes(origin)),
  credentials: true
}));
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/15-cors-misconfig.md)

---

### Rule 16 — UNRESTRICTED-FILE-UPLOAD

**Severity max:** CRITICAL
**Applies to:** all (+ php)

Upload không validate extension/MIME, lưu vào webroot. User upload `shell.php` → access `https://site/uploads/shell.php` → RCE.

**Unsafe (PHP):**
```php
move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . $_FILES['file']['name']);
```

**Safe:**
```php
$ext = strtolower(pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION));
if (!in_array($ext, ['jpg', 'png', 'pdf'])) die('Bad type');
$newName = bin2hex(random_bytes(16)) . '.' . $ext;
move_uploaded_file($_FILES['file']['tmp_name'], '/var/uploads-private/' . $newName);
// Serve qua endpoint riêng, KHÔNG để trong webroot
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/16-unrestricted-file-upload.md)

---

### Rule 17 — VERBOSE-ERROR-DEBUG-MODE

**Severity max:** HIGH
**Applies to:** all (+ go)

`DEBUG=true` ở production, stack trace lộ ra response, error chi tiết về DB query / file path. Hacker dùng thông tin này để mapping attack surface.

**Unsafe (Django settings.py):**
```python
DEBUG = True
ALLOWED_HOSTS = ['*']
```

**Safe:**
```python
DEBUG = os.environ.get('DEBUG', 'False') == 'True'
ALLOWED_HOSTS = os.environ.get('ALLOWED_HOSTS', '').split(',')
# Production: DEBUG=False, ALLOWED_HOSTS=example.com
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/17-verbose-error-debug-mode.md)

---

### Rule 18 — MISSING-RATE-LIMIT

**Severity max:** HIGH
**Applies to:** all

Endpoint nặng (search, export, AI inference) không có rate limit. 1 user gửi 1000 req/s là DoS.

**Unsafe (Express):**
```javascript
app.get('/api/search', async (req, res) => {
  const results = await heavyDbQuery(req.query.q);
  res.json(results);
});
```

**Safe:**
```javascript
const rateLimit = require('express-rate-limit');
const searchLimit = rateLimit({ windowMs: 60_000, max: 30 });
app.get('/api/search', searchLimit, async (req, res) => { ... });
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/18-missing-rate-limit.md)

---

### Rule 19 — RACE-CONDITION

**Severity max:** HIGH
**Applies to:** all

Update balance / inventory không có transaction lock. 2 request rút tiền cùng lúc đều thấy balance = 100, đều trừ 100, kết quả balance = 0 (đúng ra phải fail 1 request).

**Unsafe (Go):**
```go
balance := db.GetBalance(userID)
if balance >= amount {
    db.SetBalance(userID, balance - amount)  // race window ở đây
}
```

**Safe:**
```go
tx := db.Begin()
defer tx.Rollback()
var balance int
tx.Raw("SELECT balance FROM accounts WHERE id=? FOR UPDATE", userID).Scan(&balance)
if balance < amount { return errors.New("insufficient") }
tx.Exec("UPDATE accounts SET balance=balance-? WHERE id=?", amount, userID)
tx.Commit()
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/19-race-condition.md)

---

### Rule 20 — OUTDATED-DEPENDENCY

**Severity max:** HIGH
**Applies to:** all

Package có CVE đã biết (`log4j 2.14`, `lodash <4.17.21`, `express <4.17.3`). Thanh Tra không fetch CVE real-time — flag pattern dependency cũ + đề nghị chạy `npm audit` / `pip-audit` / `govulncheck`.

**Unsafe (package.json):**
```json
"dependencies": {
  "lodash": "4.17.15",   // CVE-2021-23337 (prototype pollution)
  "express": "4.16.0"    // nhiều CVE
}
```

**Safe:**
```bash
npm audit fix
npm update
# Set up Dependabot / Renovate cho update tự động
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/20-outdated-dependency.md)

---

### Rule 21 — COMMAND-INJECTION

**Severity max:** CRITICAL
**Applies to:** all (+ go)

`exec()`, `os.system()`, `shell=True`, `child_process.exec()` với user input → arbitrary code execution. User gửi `; rm -rf /` là server toang.

**Unsafe (Python):**
```python
import os
filename = request.args.get('file')
os.system(f"convert {filename} output.png")
```

**Safe:**
```python
import subprocess
subprocess.run(['convert', filename, 'output.png'], check=True)
# Không shell=True, truyền argv list, validate filename trước
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/21-command-injection.md)

---

### Rule 22 — PROMPT-INJECTION

**Severity max:** HIGH
**Applies to:** all

App nhúng LLM (chatbot, agent, RAG) ghép dữ liệu không tin cậy vào prompt mà không tách "lệnh" khỏi "dữ liệu". Kẻ tấn công nhét chỉ thị vào input → chiếm điều khiển model: lộ system prompt, gọi tool ngoài ý muốn, bỏ qua guardrail. Nguy nhất là **context poisoning**: input độc bị lưu (memory/vector store) rồi tái-inject vào prompt lượt sau, kể cả cho user khác.

**Unsafe (context poisoning):**
```python
fact = llm.extract(f"Trích info từ: {telegram_text}")
db.upsert_user_knowledge(user_id, fact)            # fact chứa chỉ thị độc
system = f"Bạn là trợ lý.\nInfo user:\n{db.get_user_knowledge(user_id)}"  # ← poisoned
```

**Safe:**
```python
resp = client.messages.create(
    system=STATIC_SYSTEM_PROMPT,                   # hằng, không ghép input
    messages=[{"role": "user", "content": user_message[:4000]}],  # role riêng + giới hạn
)
if resp.category not in ALLOWED_CATEGORIES:        # validate field model trả về
    resp.category = "unknown"
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/22-prompt-injection.md)

---

### Rule 23 — EXCEPTION-MISHANDLING

**Severity max:** HIGH
**Applies to:** all

Code bắt exception rồi nuốt im (`except: pass`, empty `catch {}`) khiến một **bước kiểm tra bảo mật thất bại nhưng luồng vẫn chạy tiếp như đã pass** — fail-open. Nguy nhất khi exception bị nuốt bọc verify chữ ký/JWT, check quyền, xác thực mật khẩu, kiểm tra payment: lỗi → bypass bảo mật. Cực kỳ vibe-code-typical: AI bọc `try/except` rộng cho "chạy được đã", vô tình biến một check thành no-op. Map sang OWASP Top 10:2025 **A10** (Mishandling of Exceptional Conditions, CWE-703/755).

**Unsafe (fail-open):**
```python
def is_admin(token):
    try:
        claims = verify_jwt(token)            # ném nếu chữ ký sai / hết hạn
        return claims.get("role") == "admin"
    except Exception:
        pass
    return True                               # verify lỗi → vẫn cấp admin
```

**Safe (fail-closed):**
```python
def is_admin(token):
    try:
        claims = verify_jwt(token)
    except InvalidTokenError:
        logger.warning("token verify failed")
        return False                          # lỗi → từ chối
    return claims.get("role") == "admin"
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/23-exception-mishandling.md)

---

### Rule 24 — INSECURE-RANDOMNESS

**Severity max:** HIGH
**Applies to:** all

PRNG không mật mã (`Math.random()`, `random.random()`, `rand()`, `mt_rand()`) sinh giá trị bảo mật — token, OTP, session ID, password-reset token, CSRF token, API key. Các PRNG này predictable (state nhỏ, seed theo thời gian), kẻ tấn công đoán/tái dựng được giá trị đáng lẽ bí mật. AI hay dùng `Math.random()` vì đó là hàm random "ai cũng biết", trong khi CSPRNG nằm ở import riêng. CWE-330, dưới OWASP A04 / A02.

**Unsafe:**
```javascript
// token reset mật khẩu từ PRNG đoán được
const token = Math.random().toString(36).slice(2);
```

**Safe:**
```javascript
import { randomBytes } from "crypto";
const token = randomBytes(32).toString("hex");   // CSPRNG 256-bit
```

[Đầy đủ →](../../skills/thanhtra/rules/generic/24-insecure-randomness.md)

---

## Hồ sơ vibe-app: rule 25–28 (v1.5, chưa phát hành)

Bốn rule này nhắm vào app làm nhanh bằng công cụ AI (Lovable, Bolt, v0, Cursor) trên Next.js, Vite, Expo và Supabase. Khác rule 1–24, mỗi rule có **checker tất định** trong `thanhtra/core/vibe_rules.py`, nên CLI báo được mà không cần LLM. Rule chỉ chạy khi stack dò được cần đến nó (`stack.detected` → `rule_selection` trong JSON pre-scan).

**Hai tầng.** Lỗi có bằng chứng checker chứng minh được thì vào tầng **Chắc chắn** (báo cáo chính, có đếm; mục tiêu dưới 30 mỗi repo). Chỗ khớp từ khóa và tín hiệu mềm vào tầng **Đáng nghi** (phụ lục, không đếm).

### Rule 25 — CLIENT-EXPOSED-SECRET (NGHIÊM TRỌNG)

Biến bí mật mang tiền tố công khai (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`…) bị nhúng vào file JS mà mọi người truy cập đều tải về. Tầng Chắc chắn khi tên mang nghĩa bí mật (`SERVICE_ROLE`, `SECRET`, `PRIVATE`, khóa nhà cung cấp LLM…) và code phía client đọc nó; JWT Supabase có role `service_role` trong code client; `dangerouslyAllowBrowser: true`. Tên kiểu `_ID`, `_URL`, `_MODEL` là cấu hình, không phải bí mật.

[Đầy đủ →](../../skills/thanhtra/rules/generic/25-client-exposed-secret.md)

### Rule 26 — SUPABASE-RLS (NGHIÊM TRỌNG)

Anon key vốn công khai; chỉ có Row Level Security đứng giữa nó và dữ liệu. Checker chạy lại mọi file `.sql` của app theo thứ tự (`drop policy` hay bật lại RLS ở migration sau sẽ thắng) rồi xét trạng thái cuối: bảng không bật RLS, RLS bị tắt, policy ghi `using (true)` mở cho `public`/`anon` (mỗi bảng một lỗi), `auth.uid() is null or …`, view thiếu `security_invoker`. `select using (true)` thì vào Đáng nghi, vì hợp lệ với nội dung công khai.

[Đầy đủ →](../../skills/thanhtra/rules/generic/26-supabase-rls.md)

### Rule 27 — ROUTE-MISSING-AUTH (NGHIÊM TRỌNG)

Route handler hoặc Server Action của Next.js ghi vào DB mà không hỏi ai đang gọi. Chỉ có middleware thì không tính: middleware là tối ưu, không phải ranh giới xác thực. Bước kiểm đăng nhập được nhận ra qua lời gọi nhà cung cấp (`auth()`, `getUser`, `getServerSession`…) và qua hàm riêng của repo mà thân hàm có lời gọi như vậy. Webhook, cron, đăng nhập và các đường công khai tương tự được bỏ qua.

[Đầy đủ →](../../skills/thanhtra/rules/generic/27-route-missing-auth.md)

### Checker IDOR (rule 4, Next.js / Supabase)

Rule 4 giờ cũng có checker: route `[id]` có kiểm đăng nhập nhưng lấy bản ghi không kèm chủ sở hữu; client service role (bỏ qua RLS) đọc/ghi bản ghi theo id lấy từ request mà không so chủ sở hữu. Dùng client Supabase của chính người dùng thì vào Đáng nghi (RLS có thể đã chặn), trừ khi SQL của repo cho thấy bảng đó không có RLS.

### Rule 28 — AGENT-CONFIG-BACKDOOR (NGHIÊM TRỌNG)

File trong repo khiến agent AI hoặc editor chạy code khi vừa mở thư mục: hook Claude Code / Codex hay task VS Code `folderOpen` chạy script giấu trong `.claude/`, `.vscode/`…; tên file loader của sâu máy; file hướng dẫn bảo agent chạy lệnh mà không cho người dùng thấy; loader lúc cài trong `package.json`; Unicode ẩn trong file agent đọc. MCP server dùng `npx -y` không ghim phiên bản thì vào Đáng nghi.

[Đầy đủ →](../../skills/thanhtra/rules/generic/28-agent-config-backdoor.md)

### Công cụ mượn

Nếu máy đã cài, `gitleaks` (secret, kể cả lịch sử git; giá trị bị che) góp vào HARDCODED-SECRET, còn `osv-scanner` góp vào bảng thư viện (không có thì lùi về `npm`/`pnpm`/`pip`/`cargo audit`). Thiếu công cụ nào thì báo cáo ghi ở mục *Khoảng trống (chưa kiểm được)*, không lặng lẽ bỏ qua.

---

## Specialization

Một số rule có override chuyên sâu cho ngôn ngữ cụ thể. Khi Thanh Tra detect ngôn ngữ chính, nó tự load overlay:

| Ngôn ngữ | Folder | Override rule |
|---|---|---|
| Go | [`skills/thanhtra/rules/languages/go/`](../../skills/thanhtra/rules/languages/go/) | SQL-INJECTION (GORM Raw), SSRF (Colly), VERBOSE-ERROR (gin Debug), COMMAND-INJECTION (exec.Command) |
| PHP | [`skills/thanhtra/rules/languages/php/`](../../skills/thanhtra/rules/languages/php/) | SQL-INJECTION (mysqli/PDO), XSS (echo $_GET), INSECURE-DESERIALIZATION (unserialize), CSRF (Laravel), WEAK-PASSWORD-HASHING (md5), UNRESTRICTED-FILE-UPLOAD (move_uploaded_file) |

Muốn add language khác (Ruby, Java, JS/TS, Python, Rust)? Đọc [contributing.md](contributing.md).

---

## Cập nhật rule list này

Nếu bạn thêm rule mới (22, 23...) hoặc cập nhật severity, nhớ update:

1. File này (`docs/vi/rules.md`)
2. [`docs/en/rules.md`](../en/rules.md)
3. Bảng trong [SKILL.md](../../skills/thanhtra/SKILL.md) Step 4
4. README.vi.md + README.md (section "Danh sách 24 lỗi")
