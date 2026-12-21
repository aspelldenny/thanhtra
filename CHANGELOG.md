# Changelog

Release notes for earlier versions are on the [GitHub releases page](https://github.com/aspelldenny/thanhtra/releases).

## v1.5.0 (2026-12-21)

The vibe-app profile: checks aimed at apps built quickly with AI tools (Next.js, Vite, Supabase), two result tiers, and reports for three audiences.

This release does not claim a detection rate. Thanh Tra is an AI-assisted static review, not a guarantee that an app is safe.

### New

- **Rules 25–28, with deterministic checkers** (28 rules in all). They need no LLM:
  - `CLIENT-EXPOSED-SECRET`: a secret key in code that ships to the browser.
  - `SUPABASE-RLS`: a table without row-level security, or with a policy open to everyone.
  - `ROUTE-MISSING-AUTH`: a route that writes data without checking the session.
  - `AGENT-CONFIG-BACKDOOR`: a repo config that makes an AI agent or editor run commands.
- **IDOR checker** for Next.js / Supabase routes that check login but not ownership.
- **Stack detection** picks which rules run. Supabase rules do not run on an app without Supabase, for example.
- **Two tiers:** *Certain* findings come from deterministic checkers, are counted and go in the main report. *Suspect* findings are keyword hits; they go in an appendix and are not counted.
- **gitleaks and osv-scanner** run when they are installed. gitleaks looks for secrets, including in git history. osv-scanner looks for dependencies with published vulnerabilities and sends only package names and versions to osv.dev. Neither tool is bundled.
- **Markdown reports** (`scan --report md`, Vietnamese by default, `--lang en`) for three audiences:
  - `--audience owner` (report A): plain language for the app owner, about 4 pages at most.
  - `--audience dev` (report B): every item with location, evidence, why this severity, how to fix and how to check the fix.
  - `--audience retest` (report C): fixed / partly fixed / not fixed / not enough information / new, after a fix. Use it with `--retest-of`, `--findings` and `--retest-review`.
  - Every finding carries a **confidence level** (visible in the code / depends on configuration / owner must confirm / recommendation), separate from severity. Effort is Small / Medium / Large, never a deadline.
  - `--context` quotes the client's description of the app. `--reader` names who reviewed the findings.
- **`thanhtra report`**:
  - `from-scan` builds one canonical findings JSON (`thanhtra-findings/v1`).
  - `render` writes reports A and B from that JSON.
  - `verify --strict` checks with plain code, no LLM, that both reports match the data. It checks IDs, tallies, the group mapping, that every item has an acceptance check, that report A stays within its length budget, and that no internal note or secret value leaks.

### Changed

- **Fewer false positives in keyword hotspots:** app code is checked first; docs, tests and comments are skipped.
- **gitleaks runs by default when installed**, so a scan can take longer and report more. Turn it off with `--no-gitleaks`.
- **Report A is shorter:**
  - Low-severity issues take one line each.
  - The reasoning behind each confidence level is cut to one sentence; the full text is in report B.
  - The scope section is four lines.
  - `scan --audience owner` and `report render` now produce report A through the same code.

### Fixed

- **A scan path that does not exist, or is a file instead of a folder, is now an error.** `scan`, `prescan`, and `triage` when it runs its own pre-scan, exit with code 2 and print `nothing was scanned`. Before, they returned an empty, clean-looking result, so a mistyped path in CI passed.

### Compatibility

No option was removed or renamed; everything above is additive. Python 3.10+, standard library only.

---

## v1.5.0 (21/12/2026), tóm tắt tiếng Việt

- **Hồ sơ vibe-app.** Thêm 4 luật mới (25–28) cho Next.js, Vite và Supabase, có checker tất định, tổng 28 luật:
  - khóa bí mật lộ ra trình duyệt;
  - bảng Supabase thiếu RLS;
  - route ghi dữ liệu không kiểm đăng nhập;
  - cấu hình làm agent tự chạy lệnh.

  Thêm checker IDOR, và dò stack để chọn luật.
- **Hai tầng kết quả:** Chắc chắn (được đếm) và Đáng nghi (phụ lục, không đếm).
- **Công cụ ngoài:** gọi gitleaks và osv-scanner khi máy có cài.
- **Ba bản báo cáo:**
  - A cho chủ app, viết bằng lời thường;
  - B cho lập trình viên;
  - C để kiểm lại sau khi sửa.
- **Lệnh `thanhtra report`:** `from-scan`, `render` và `verify --strict`. `verify --strict` kiểm bằng code thường, không dùng LLM.
- **Đã sửa:** quét đường dẫn không tồn tại giờ báo lỗi, mã thoát 2, thay vì báo sạch.
- **Tương thích:** không bỏ tuỳ chọn nào. Bản phát hành này không hứa tỉ lệ bắt lỗi nào.
