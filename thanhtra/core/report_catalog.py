"""Per-rule wording shared by the three report audiences (owner / developer / re-test).

Everything here is deterministic: confidence and severity basis are derived from the
finding's rule, severity, tier and source, never from a model. Wording for the owner
report only claims what the checker actually proved (see ``CONSEQUENCE``).
"""

from __future__ import annotations

import re

CONFIDENCE_LEVELS = ("evident", "config", "owner", "recommendation")
CONFIDENCE_NAMES = {
    "vi": {"evident": "Thấy rõ trong code", "config": "Tuỳ cấu hình",
           "owner": "Cần chủ app xác nhận", "recommendation": "Khuyến nghị"},
    "en": {"evident": "Visible in the code", "config": "Depends on configuration",
           "owner": "Needs owner confirmation", "recommendation": "Recommendation"},
}
CONFIDENCE_HELP = {
    "vi": {
        "evident": "Đọc code là thấy lỗi, không phụ thuộc cài đặt bên ngoài.",
        "config": "Code cho thấy rủi ro; có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài repo (trang quản trị, biến môi trường) mà Thanh Tra không xem được.",
        "owner": "Có dấu hiệu, nhưng chỉ chủ app biết được là thật hay không (khóa còn dùng không, chức năng có chủ đích không).",
        "recommendation": "Không phải lỗ hổng: thói quen nên đổi để giảm rủi ro về sau. Không tính vào số lỗi.",
    },
    "en": {
        "evident": "The flaw is visible in the code and does not depend on outside settings.",
        "config": "The code shows the risk; whether it is real depends on settings outside the repo (dashboard, environment) that Thanh Tra cannot see.",
        "owner": "There is a sign of it, but only the owner can tell if it is real (is the key still live, is the behaviour intended).",
        "recommendation": "Not a vulnerability: a habit worth changing to lower future risk. Not counted as a finding.",
    },
}

EFFORT_NAMES = {"vi": {"S": "Nhỏ", "M": "Vừa", "L": "Lớn"}, "en": {"S": "Small", "M": "Medium", "L": "Large"}}
EFFORT = {
    "CLIENT-EXPOSED-SECRET": "M",   # rotate the key and move the call behind the server
    "SUPABASE-RLS": "M",            # write and test policies per table
    "ROUTE-MISSING-AUTH": "S",
    "IDOR": "S",
    "HARDCODED-SECRET": "S",        # rotate + move to env
    "AGENT-CONFIG-BACKDOOR": "S",
    "OUTDATED-DEPENDENCY": "S",
}

SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "⚪"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Autorun of a repo script whose body does nothing dangerous (no network, process,
# file or env access): a habit to change, not a vulnerability.
_DANGEROUS_JS = re.compile(
    r"\b(fetch|XMLHttpRequest|https?\.|net\.|child_process|exec(Sync)?|spawn(Sync)?|eval|Function\(|"
    r"fs\.|readFile|writeFile|process\.env|require\(|import\s|import\(|Buffer\.from|atob)\b"
)


def is_inert_script(text: str) -> bool:
    body = re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)
    return bool(body.strip()) and len(body) < 2000 and not _DANGEROUS_JS.search(body)


def confidence_of(f: dict) -> str:
    c = f.get("confidence")
    if c in CONFIDENCE_LEVELS:
        return c
    if f.get("tier") == "suspect":
        return "owner"
    title = str(f.get("title", ""))
    if f.get("rule_id") == "SUPABASE-RLS" and "without `enable row level security`" in title:
        return "config"  # may have been enabled in the Supabase dashboard
    if f.get("source") == "gitleaks" and "git history only" in title:
        return "owner"   # is the key still live? only the owner knows
    return "evident"


# Why a finding got its severity, by (rule, severity). Same rule, different severity
# always has a stated reason.
SEVERITY_BASIS = {
    "vi": {
        ("SUPABASE-RLS", "CRITICAL"): "người ngoài sửa hoặc ghi được dữ liệu, hoặc đọc được mà không cần đăng nhập",
        ("SUPABASE-RLS", "HIGH"): "phải đăng nhập mới đọc được dữ liệu của người khác; không sửa được",
        ("SUPABASE-RLS", "MEDIUM"): "dữ liệu mở cho mọi người đọc; có thể là nội dung công khai có chủ đích",
        ("CLIENT-EXPOSED-SECRET", "CRITICAL"): "khóa lộ ra trình duyệt là loại bỏ qua mọi phân quyền (service role)",
        ("CLIENT-EXPOSED-SECRET", "HIGH"): "khóa lộ ra trình duyệt cho phép dùng dịch vụ trả phí hoặc dữ liệu dưới tên app",
        ("ROUTE-MISSING-AUTH", "CRITICAL"): "người chưa đăng nhập ghi được dữ liệu bằng quyền quản trị",
        ("ROUTE-MISSING-AUTH", "HIGH"): "người chưa đăng nhập ghi hoặc đổi được dữ liệu",
        ("ROUTE-MISSING-AUTH", "MEDIUM"): "người chưa đăng nhập đổi được dữ liệu ít nhạy cảm",
        ("IDOR", "CRITICAL"): "người đã đăng nhập sửa hoặc xoá được dữ liệu của người khác bằng quyền quản trị",
        ("IDOR", "HIGH"): "phải đăng nhập mới khai thác được, nhưng xem hoặc sửa được dữ liệu của người khác",
        ("HARDCODED-SECRET", "CRITICAL"): "khóa nằm trong file của app hiện tại; ai đọc được repo là dùng được",
        ("HARDCODED-SECRET", "HIGH"): "khóa chỉ còn trong lịch sử git; vẫn dùng được nếu chưa đổi",
        ("HARDCODED-SECRET", "MEDIUM"): "trông giống khóa nhưng có thể là giá trị mẫu",
        ("AGENT-CONFIG-BACKDOOR", "CRITICAL"): "cấu hình chạy lệnh ẩn ngay khi mở thư mục, có hình dạng của mã độc đã biết",
        ("AGENT-CONFIG-BACKDOOR", "MEDIUM"): "công cụ tự tải bản mới nhất từ internet mỗi lần chạy",
        ("AGENT-CONFIG-BACKDOOR", "LOW"): "có cơ chế tự chạy, nhưng thứ nó chạy hiện vô hại",
    },
    "en": {
        ("SUPABASE-RLS", "CRITICAL"): "outsiders can write or change data, or read it without logging in",
        ("SUPABASE-RLS", "HIGH"): "a login is needed to read other users' data; no writes",
        ("SUPABASE-RLS", "MEDIUM"): "data is readable by everyone; may be public content on purpose",
        ("CLIENT-EXPOSED-SECRET", "CRITICAL"): "the key shipped to the browser bypasses all permissions (service role)",
        ("CLIENT-EXPOSED-SECRET", "HIGH"): "the key shipped to the browser lets anyone use a paid service or data as the app",
        ("ROUTE-MISSING-AUTH", "CRITICAL"): "anonymous callers write data with admin rights",
        ("ROUTE-MISSING-AUTH", "HIGH"): "anonymous callers write or change data",
        ("ROUTE-MISSING-AUTH", "MEDIUM"): "anonymous callers change low-sensitivity data",
        ("IDOR", "CRITICAL"): "a logged-in user changes or deletes other users' data with admin rights",
        ("IDOR", "HIGH"): "needs a login, but reads or changes other users' data",
        ("HARDCODED-SECRET", "CRITICAL"): "the key is in the app's current files; anyone who can read the repo can use it",
        ("HARDCODED-SECRET", "HIGH"): "the key is only in git history; still usable unless rotated",
        ("HARDCODED-SECRET", "MEDIUM"): "looks like a key but may be a sample value",
        ("AGENT-CONFIG-BACKDOOR", "CRITICAL"): "config runs a hidden command when the folder is opened, shaped like known malware",
        ("AGENT-CONFIG-BACKDOOR", "MEDIUM"): "a tool pulls the newest version from the internet on every start",
        ("AGENT-CONFIG-BACKDOOR", "LOW"): "an autorun mechanism exists, but what it runs is harmless today",
    },
}


def severity_basis(f: dict, lang: str) -> str:
    table = SEVERITY_BASIS.get(lang, SEVERITY_BASIS["vi"])
    return table.get((f.get("rule_id"), f.get("severity")), "")


# Owner-report wording. Consequences say only what the checker proved; anything that
# depends on data the checker did not see (which columns exist, whether a key is live)
# is phrased conditionally.
PLAIN = {
    "vi": {
        "CLIENT-EXPOSED-SECRET": {
            "name": "Khóa bí mật bị đưa ra trình duyệt",
            "consequence": "Ai mở web cũng lấy được khóa này bằng công cụ có sẵn trong trình duyệt, rồi dùng nó dưới danh nghĩa app. Nếu là khóa quản trị cơ sở dữ liệu thì người đó đọc, sửa, xoá được dữ liệu mà không cần đăng nhập.",
            "fix": "Đổi khóa mới và huỷ khóa cũ (coi như đã bị lấy). Chuyển phần dùng khóa này về máy chủ; trình duyệt chỉ gọi máy chủ.",
        },
        "SUPABASE-RLS": {
            "name": "Bảng dữ liệu chưa được khóa theo từng người dùng",
            "consequence": "Supabase cho phép đọc thẳng dữ liệu bằng khóa công khai của app. Bảng không có khóa từng dòng, hoặc có khóa nhưng mở cho mọi người, thì người khác đọc (và có thể sửa) được dữ liệu không phải của mình.",
            "fix": "Bật khóa từng dòng (RLS) cho các bảng này và viết quy tắc «mỗi người chỉ thấy phần của mình». Thử bằng hai tài khoản khác nhau.",
        },
        "ROUTE-MISSING-AUTH": {
            "name": "Chức năng thay đổi dữ liệu không hỏi ai đang dùng",
            "consequence": "Người chưa đăng nhập gọi thẳng được chức năng này để ghi hoặc đổi dữ liệu.",
            "fix": "Bắt đăng nhập ngay trong chức năng đó (không chỉ dựa vào lớp chặn chung), rồi kiểm người dùng có quyền với dữ liệu đó không.",
        },
        "IDOR": {
            "name": "Xem hoặc sửa được dữ liệu của người khác",
            "consequence": "Người đã đăng nhập đổi số thứ tự trong yêu cầu là xem hoặc sửa được bản ghi của người khác.",
            "fix": "Trước khi trả hoặc sửa dữ liệu, so chủ của bản ghi với người đang đăng nhập.",
        },
        "HARDCODED-SECRET": {
            "name": "Khóa hoặc mật khẩu viết thẳng trong code",
            "consequence": "Ai đọc được mã nguồn (người làm cùng, người làm cũ, hoặc mọi người nếu repo công khai) dùng được khóa này. Nếu khóa còn hiệu lực, họ dùng dịch vụ dưới tên app và chủ app chịu chi phí.",
            "fix": "Đổi khóa mới, huỷ khóa cũ, rồi đọc khóa từ biến môi trường trên máy chủ. Bỏ «giá trị dự phòng» viết sẵn.",
        },
        "AGENT-CONFIG-BACKDOOR": {
            "name": "Cấu hình tự chạy lệnh trên máy lập trình viên",
            "consequence": "Khi lập trình viên mở thư mục hoặc cài thư viện, một đoạn lệnh trong repo tự chạy trên máy họ. Nếu đoạn đó bị thay bằng mã độc, máy và các khóa trên máy có thể bị lấy.",
            "fix": "Xoá cơ chế tự chạy nếu không thật cần; nếu cần thì giữ ngắn, đọc kỹ mỗi lần có thay đổi.",
        },
        "OUTDATED-DEPENDENCY": {
            "name": "Phần mềm nền có lỗ hổng đã được công bố",
            "consequence": "Một số thư viện app dùng có lỗ hổng đã công khai. Mức ảnh hưởng tuỳ app có dùng đúng phần bị lỗi hay không.",
            "fix": "Nâng các thư viện lên bản đã vá (thường cùng dòng phiên bản) và chạy thử lại app.",
        },
    },
    "en": {
        "CLIENT-EXPOSED-SECRET": {
            "name": "Secret key shipped to the browser",
            "consequence": "Anyone visiting the site can copy this key with the browser's built-in tools and use it as the app. If it is the database admin key, they can read, change and delete data without logging in.",
            "fix": "Issue a new key and revoke the old one (assume it is taken). Move the code that uses it to the server; the browser only calls the server.",
        },
        "SUPABASE-RLS": {
            "name": "Data tables not locked per user",
            "consequence": "Supabase lets anyone read data directly with the app's public key. A table without row-level security, or with a rule open to everyone, lets people read (and possibly change) data that is not theirs.",
            "fix": "Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'. Test with two different accounts.",
        },
        "ROUTE-MISSING-AUTH": {
            "name": "A data-changing feature does not check who is calling",
            "consequence": "Someone who is not logged in can call this feature directly to write or change data.",
            "fix": "Require login inside that feature (not only in a shared front gate), then check the user may touch that data.",
        },
        "IDOR": {
            "name": "Other users' data can be viewed or changed",
            "consequence": "A logged-in user changes the number in a request and gets or edits someone else's record.",
            "fix": "Before returning or changing a record, compare its owner with the logged-in user.",
        },
        "HARDCODED-SECRET": {
            "name": "Key or password written into the code",
            "consequence": "Anyone who can read the source (team members, former staff, everyone if the repo is public) can use this key. If it is still live, they use the service as the app and the owner pays.",
            "fix": "Issue a new key, revoke the old one, and read the key from a server environment variable. Remove built-in fallback values.",
        },
        "AGENT-CONFIG-BACKDOOR": {
            "name": "Config that runs commands on the developer's machine",
            "consequence": "When a developer opens the folder or installs packages, a command from the repo runs on their machine. If it is ever swapped for malware, that machine and its keys can be taken.",
            "fix": "Remove the autorun if it is not really needed; if it is, keep it short and review every change to it.",
        },
        "OUTDATED-DEPENDENCY": {
            "name": "Libraries with published vulnerabilities",
            "consequence": "Some libraries the app uses have publicly known flaws. The impact depends on whether the app uses the affected part.",
            "fix": "Upgrade those libraries to the patched version (usually the same major line) and re-test the app.",
        },
    },
}

GENERIC_PLAIN = {
    "vi": {"name": "Lỗi bảo mật khác", "consequence": "Xem bản kỹ thuật (B) để biết chi tiết.",
           "fix": "Lập trình viên làm theo bản kỹ thuật (B)."},
    "en": {"name": "Other security issue", "consequence": "See the technical report (B) for details.",
           "fix": "The developer follows the technical report (B)."},
}


def plain(rule_id: str, lang: str) -> dict:
    return PLAIN.get(lang, PLAIN["vi"]).get(rule_id) or GENERIC_PLAIN.get(lang, GENERIC_PLAIN["vi"])


# Acceptance criteria for the developer report: how to know the fix is done.
ACCEPTANCE = {
    "vi": {
        "CLIENT-EXPOSED-SECRET": "Khóa cũ đã bị huỷ trên trang nhà cung cấp; tìm tên biến trong bản build (`.next/static`) không còn thấy; quét lại không còn mục này.",
        "SUPABASE-RLS": "Mọi bảng trong schema `public` bật RLS; đăng nhập tài khoản A không đọc hay sửa được dòng của tài khoản B (thử bằng khóa anon và bằng phiên đăng nhập); quét lại không còn mục này.",
        "ROUTE-MISSING-AUTH": "Gọi chức năng không kèm phiên đăng nhập thì nhận 401 và dữ liệu không đổi; quét lại không còn mục này.",
        "IDOR": "Tài khoản A gọi với id bản ghi của B thì nhận 403/404; quét lại không còn mục này.",
        "HARDCODED-SECRET": "Khóa cũ đã bị huỷ; code chỉ đọc khóa từ biến môi trường và báo lỗi khi thiếu; quét lại (kể cả gitleaks) không còn mục này.",
        "AGENT-CONFIG-BACKDOOR": "Cơ chế tự chạy đã bỏ, hoặc đã được người trong nhóm đọc và ghi lại lý do giữ; quét lại không còn mục Chắc chắn.",
        "OUTDATED-DEPENDENCY": "File lock dùng bản đã vá; quét lại (osv-scanner) không còn mã lỗi này; app chạy thử bình thường.",
    },
    "en": {
        "CLIENT-EXPOSED-SECRET": "The old key is revoked at the provider; the variable name no longer appears in the build output (`.next/static`); a rescan no longer lists this finding.",
        "SUPABASE-RLS": "Every table in schema `public` has RLS on; user A cannot read or change user B's rows (tested with the anon key and with a session); a rescan no longer lists this finding.",
        "ROUTE-MISSING-AUTH": "Calling without a session returns 401 and changes nothing; a rescan no longer lists this finding.",
        "IDOR": "User A calling with user B's record id gets 403/404; a rescan no longer lists this finding.",
        "HARDCODED-SECRET": "The old key is revoked; the code reads the key only from the environment and fails when it is missing; a rescan (gitleaks included) no longer lists this finding.",
        "AGENT-CONFIG-BACKDOOR": "The autorun is removed, or someone on the team has read it and recorded why it stays; a rescan no longer lists a Certain finding.",
        "OUTDATED-DEPENDENCY": "The lockfile pins the patched version; a rescan (osv-scanner) no longer lists the advisory; the app still runs.",
    },
}


def acceptance(rule_id: str, lang: str) -> str:
    return ACCEPTANCE.get(lang, ACCEPTANCE["vi"]).get(rule_id, "")


POSITIONING = {
    "vi": "Rà soát bảo mật tĩnh có AI hỗ trợ: máy quét tất định cộng AI đọc mã theo bộ luật Thanh Tra. Không có chuyên gia người đọc code, không thử tấn công trên bản đang chạy, không phải cam kết rằng app an toàn tuyệt đối.",
    "en": "AI-assisted static security review: deterministic scanner plus an AI reading the code against Thanh Tra's rules. No human security expert reads the code, nothing is attacked on the running app, and this is not a guarantee that the app is secure.",
}
