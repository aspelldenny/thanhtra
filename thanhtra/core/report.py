"""Render a scan document as a readable two-tier Markdown report (vi / en).

Main report = CERTAIN tier only (definite evidence, counted).
Appendix   = SUSPECT tier (keyword hotspots, never counted) + coverage gaps.
Secret values never appear: evidence strings are already masked upstream.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from pathlib import Path

from thanhtra.core import report_catalog as cat

# ASVS 5.0 chapters (github.com/OWASP/ASVS, 5.0/en): which part Thanh Tra checks.
# status: "certain" = deterministic checker in the main report, "suspect" = keyword
# hotspots in the appendix only, "none" = not checked at all.
ASVS_CHAPTERS = [
    ("V1", "Encoding and Sanitization", "suspect", "SQL-INJECTION, XSS, COMMAND-INJECTION, PATH-TRAVERSAL"),
    ("V2", "Validation and Business Logic", "none", ""),
    ("V3", "Web Frontend Security", "suspect", "CORS-MISCONFIG, CSRF"),
    ("V4", "API and Web Service", "certain", "ROUTE-MISSING-AUTH (Next.js); MASS-ASSIGNMENT keyword only"),
    ("V5", "File Handling", "suspect", "UNRESTRICTED-FILE-UPLOAD, PATH-TRAVERSAL"),
    ("V6", "Authentication", "suspect", "BRUTE-FORCE, MISSING-RATE-LIMIT, WEAK-PASSWORD-HASHING"),
    ("V7", "Session Management", "none", ""),
    ("V8", "Authorization", "certain", "SUPABASE-RLS, IDOR, ROUTE-MISSING-AUTH (Next.js / Supabase)"),
    ("V9", "Self-contained Tokens", "suspect", "JWT-NONE-ALGORITHM; service_role JWT in client is certain"),
    ("V10", "OAuth and OIDC", "none", ""),
    ("V11", "Cryptography", "suspect", "INSECURE-RANDOMNESS, WEAK-PASSWORD-HASHING"),
    ("V12", "Secure Communication", "none", ""),
    ("V13", "Configuration", "certain", "HARDCODED-SECRET (gitleaks), CLIENT-EXPOSED-SECRET, AGENT-CONFIG-BACKDOOR"),
    ("V14", "Data Protection", "certain", "CLIENT-EXPOSED-SECRET; data classification not checked"),
    ("V15", "Secure Coding and Architecture", "certain", "OUTDATED-DEPENDENCY (osv-scanner); SLOPSQUATTING, RACE-CONDITION keyword only"),
    ("V16", "Security Logging and Error Handling", "suspect", "EXCEPTION-MISHANDLING, VERBOSE-ERROR-DEBUG-MODE"),
    ("V17", "WebRTC", "none", ""),
]


ASVS_VI = {"V2": "kiểm tra dữ liệu nhập và logic nghiệp vụ", "V7": "quản lý phiên đăng nhập",
           "V10": "đăng nhập qua bên thứ ba (OAuth)", "V12": "mã hoá đường truyền", "V17": "gọi video (WebRTC)"}


def finding_id(f: dict) -> str:
    """Stable across rescans: rule + file + issue text without line numbers or counts."""
    title = re.sub(r"\d+", "#", str(f.get("title", "")))
    digest = hashlib.sha1(f"{f.get('rule_id')}|{f.get('path')}|{title}".encode()).hexdigest()[:6]
    return f"TT-{digest}"

STRINGS = {
    "vi": {
        "title": "Báo cáo bảo mật Thanh Tra",
        "scanned": "Thư mục quét",
        "generated": "Thời điểm",
        "stack": "Stack phát hiện được",
        "none": "không có",
        "rules": "Luật đã chạy",
        "skipped": "Luật bỏ qua",
        "certain": "Lỗi chắc chắn",
        "certain_note": "Mỗi mục dưới đây có bằng chứng xác định trong mã. Đây là phần cần sửa.",
        "certain_none": "Không tìm thấy lỗi chắc chắn nào trong các luật đã chạy.",
        "over_target": "Số lỗi chắc chắn vượt mục tiêu 30: nên xem lại luật nào đang báo nhiều.",
        "sev": "Mức", "rule": "Luật", "where": "Vị trí", "what": "Vấn đề",
        "evidence": "Bằng chứng", "fix": "Cách sửa", "source": "Nguồn",
        "deps": "Thư viện có lỗi đã công bố",
        "deps_none": "Không có thư viện nào dính lỗi đã công bố (hoặc chưa kiểm được, xem Khoảng trống).",
        "pkg": "Gói", "ver": "Phiên bản", "adv": "Mã lỗi", "fixv": "Bản đã vá", "npkg": "gói", "nadv": "mã lỗi",
        "appendix": "Phụ lục: chỗ đáng nghi (không tính là lỗi)",
        "appendix_note": "Các dòng khớp từ khoá. Phần lớn là bình thường; chỉ nên đọc khi có thời gian. Không đếm vào số lỗi.",
        "count": "Số chỗ", "top": "Ví dụ",
        "gaps": "Khoảng trống (chưa kiểm được)",
        "disclaimer": "Báo cáo tự động, không thay thế pentest. Lỗi chắc chắn vẫn nên được người hiểu mã xác nhận trước khi sửa.",
        "s_scope": "Phạm vi", "s_method": "Phương pháp", "s_threat": "Mô hình mối đe doạ",
        "s_notchecked": "Chưa kiểm", "s_retest": "Kiểm lại sau khi sửa",
        "commit": "Commit", "branch": "Nhánh", "dirty": "File chưa commit lúc quét", "files": "Số file đã đọc",
        "nogit": "không phải repo git (không gắn được commit)",
        "method_text": "Thanh Tra {ver}. Bằng chứng tầng Chắc chắn do checker tất định tạo ra (đọc mã và SQL, không chạy app, không gửi mã nguồn đi đâu; osv-scanner chỉ gửi tên và phiên bản gói tới osv.dev). Công cụ mượn: {tools}. Tầng Đáng nghi là chỗ khớp từ khoá, chỉ để tham khảo.",
        "reader": "Người/model đã đọc lại kết quả", "reader_none": "chưa có (chỉ checker tất định)",
        "tool_missing": "không cài",
        "ctx": "Bối cảnh khách cung cấp", "ctx_none": "Khách chưa cung cấp bối cảnh (`--context`). Mô hình dưới đây chỉ dựa vào mã.",
        "assets": "Tài sản cần bảo vệ", "entries": "Cửa vào", "boundaries": "Ranh giới tin cậy",
        "tables": "Bảng dữ liệu", "no_rls": "chưa bật RLS", "server_secrets": "Biến môi trường phía server (chỉ tên)",
        "routes": "Route handler", "actions": "Server Action", "client_db": "File client gọi thẳng Supabase",
        "agent_files": "File cấu hình agent/editor",
        "b_browser": "Trình duyệt ↔ Supabase: ai có anon key (tức là mọi người) đọc/ghi được những gì RLS cho phép.",
        "b_server": "Trình duyệt ↔ route/Server Action: mỗi handler phải tự hỏi ai đang gọi; middleware không phải ranh giới.",
        "b_service": "Code phía server giữ service role: bỏ qua RLS, nên mọi id nhận từ request phải được so với chủ sở hữu.",
        "b_dev": "Máy lập trình viên ↔ repo: hook, task, file hướng dẫn agent có thể chạy lệnh khi mở thư mục.",
        "asvs_intro": "Theo chương của OWASP ASVS 5.0 (đối chiếu theo chương, chưa theo từng yêu cầu L1). Chương «chưa kiểm» cần người kiểm hoặc pentest.",
        "chapter": "Chương", "status": "Thanh Tra kiểm", "how": "Bằng gì",
        "st_certain": "Có (tầng Chắc chắn, một phần)", "st_suspect": "Chỉ dò từ khoá (phụ lục)", "st_none": "Chưa kiểm",
        "retest_how": "Sửa xong, quét lại với `--retest-of <file JSON của lần quét này>` để biết lỗi nào đã hết, lỗi nào còn, lỗi nào mới. Mỗi lỗi có mã `TT-…` cố định giữa các lần quét.",
        "fixed": "Đã sửa", "still": "Còn", "new": "Mới xuất hiện", "id": "Mã", "state": "Trạng thái",
        "prev_scan": "So với lần quét",
        "sev_names": {"CRITICAL": "NGHIÊM TRỌNG", "HIGH": "CAO", "MEDIUM": "TRUNG BÌNH", "LOW": "THẤP"},
        "conf": "Độ chắc chắn", "basis": "Cơ sở xếp mức", "effort": "Công sức sửa", "accept": "Tiêu chí nghiệm thu",
        "recs": "Khuyến nghị (không tính là lỗi)",
        "partial": "Sửa một phần", "unknown": "Chưa đủ thông tin", "notfixed": "Chưa sửa",
        "unknown_why_rule": "luật này không chạy ở lần quét mới",
        "unknown_why_config": "code vẫn như cũ; lỗi tuỳ cấu hình, cần ảnh chụp hoặc bản xuất cài đặt (trang quản trị, biến môi trường) để xác nhận đã xử lý",
        "unknown_why_manual": "mục do AI đọc mã tìm ra, máy không tự quét lại được; cần đọc lại mã",
        "reviewed": "(đọc lại)",
        "retest_title": "Báo cáo kiểm lại sau khi sửa", "retest_summary": "Tóm tắt", "total": "Tổng",
        "retest_need_prev": "Cần `--retest-of <JSON lần quét trước>` để làm báo cáo kiểm lại.",
        "retest_legend": "Đã sửa: lỗi không còn. Sửa một phần: cùng loại lỗi vẫn còn ở cùng file nhưng đã khác đi. Chưa sửa: vẫn y như cũ. Chưa đủ thông tin: chỉ đọc code thì chưa kết luận được (lý do ghi ở từng dòng). Mới: lỗi chưa có ở lần trước.",
        "positioning": "Định vị",
    },
    "en": {
        "title": "Thanh Tra security report",
        "scanned": "Scanned folder",
        "generated": "Generated",
        "stack": "Detected stack",
        "none": "none",
        "rules": "Rules run",
        "skipped": "Rules skipped",
        "certain": "Certain findings",
        "certain_note": "Each item below has definite evidence in the code. This is what needs fixing.",
        "certain_none": "No certain findings for the rules that ran.",
        "over_target": "Certain findings exceed the target of 30: review which rule is reporting the most.",
        "sev": "Severity", "rule": "Rule", "where": "Location", "what": "Issue",
        "evidence": "Evidence", "fix": "Fix", "source": "Source",
        "deps": "Dependencies with published vulnerabilities",
        "deps_none": "No dependency with a published vulnerability (or not checked, see Gaps).",
        "pkg": "Package", "ver": "Version", "adv": "Advisory", "fixv": "Fixed in", "npkg": "packages", "nadv": "advisories",
        "appendix": "Appendix: suspect spots (not counted as findings)",
        "appendix_note": "Keyword matches. Most are benign; read when you have time. Not counted as findings.",
        "count": "Spots", "top": "Examples",
        "gaps": "Gaps (could not be checked)",
        "disclaimer": "Automated report, not a pentest. Certain findings should still be confirmed by someone who knows the code before fixing.",
        "s_scope": "Scope", "s_method": "Method", "s_threat": "Threat model",
        "s_notchecked": "Not checked", "s_retest": "Re-test after fixes",
        "commit": "Commit", "branch": "Branch", "dirty": "Uncommitted files at scan time", "files": "Files read",
        "nogit": "not a git repository (no commit to pin)",
        "method_text": "Thanh Tra {ver}. Certain-tier evidence comes from deterministic checkers (reads code and SQL; does not run the app or send source code anywhere; osv-scanner sends only package names and versions to osv.dev). Borrowed tools: {tools}. The Suspect tier is keyword matches, for reference only.",
        "reader": "Reviewed by (person / model)", "reader_none": "nobody yet (deterministic checkers only)",
        "tool_missing": "not installed",
        "ctx": "Context supplied by the client", "ctx_none": "No context supplied (`--context`). The model below is derived from the code only.",
        "assets": "Assets", "entries": "Entry points", "boundaries": "Trust boundaries",
        "tables": "Data tables", "no_rls": "RLS not enabled", "server_secrets": "Server-side environment variables (names only)",
        "routes": "Route handlers", "actions": "Server Actions", "client_db": "Client files querying Supabase directly",
        "agent_files": "Agent / editor config files",
        "b_browser": "Browser ↔ Supabase: whoever holds the anon key (everyone) can read and write what RLS allows.",
        "b_server": "Browser ↔ route / Server Action: each handler must check the caller itself; middleware is not a boundary.",
        "b_service": "Server code holding the service role bypasses RLS, so every id taken from a request must be checked against its owner.",
        "b_dev": "Developer machine ↔ repo: hooks, tasks and agent instruction files can run commands when the folder is opened.",
        "asvs_intro": "By OWASP ASVS 5.0 chapter (mapped per chapter, not yet per L1 requirement). Chapters marked not checked need a human reviewer or a pentest.",
        "chapter": "Chapter", "status": "Thanh Tra checks", "how": "With",
        "st_certain": "Yes (Certain tier, partly)", "st_suspect": "Keyword scan only (appendix)", "st_none": "Not checked",
        "retest_how": "After fixing, rescan with `--retest-of <this scan's JSON>` to see which findings are gone, which remain and which are new. Every finding has a `TT-…` ID that stays the same between scans.",
        "fixed": "Fixed", "still": "Still present", "new": "New", "id": "ID", "state": "Status",
        "prev_scan": "Compared with scan of",
        "sev_names": {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"},
        "conf": "Confidence", "basis": "Why this severity", "effort": "Effort to fix", "accept": "Acceptance criteria",
        "recs": "Recommendations (not counted as findings)",
        "partial": "Partly fixed", "unknown": "Not enough information", "notfixed": "Not fixed",
        "unknown_why_rule": "this rule did not run in the new scan",
        "unknown_why_config": "the code is unchanged; this finding depends on configuration, so a screenshot or export of the settings (dashboard, environment) is needed to confirm it was handled",
        "unknown_why_manual": "found by the AI code reading; the machine cannot re-check it, the code must be re-read",
        "reviewed": "(re-read)",
        "retest_title": "Re-test report after fixes", "retest_summary": "Summary", "total": "Total",
        "retest_need_prev": "A re-test report needs `--retest-of <previous scan JSON>`.",
        "retest_legend": "Fixed: the finding is gone. Partly fixed: the same kind of finding remains in the same file but has changed. Not fixed: unchanged. Not enough information: the code alone cannot settle it (the reason is on each row). New: not present last time.",
        "positioning": "Positioning",
    },
}


def _cell(text: object) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(document: dict, lang: str = "vi", appendix_examples: int = 3) -> str:
    t = STRINGS.get(lang, STRINGS["vi"])
    cn = cat.CONFIDENCE_NAMES.get(lang, cat.CONFIDENCE_NAMES["vi"])
    en = cat.EFFORT_NAMES.get(lang, cat.EFFORT_NAMES["vi"])
    ev = document.get("evidence") or {}
    summary = document.get("summary") or {}
    tiers = ev.get("tiers") or {}
    certain = ev.get("certain_findings") or []
    selection = ev.get("rule_selection") or []
    out: list[str] = []
    w = out.append

    scope = ev.get("scope") or {}
    w(f"# {t['title']}")
    w("")
    w(f"## {t['s_scope']}")
    w("")
    # Only the folder name: a report is handed to clients, the local path leaks the scanner's username.
    w(f"- **{t['scanned']}:** `{Path(str(document.get('root', '') or '.')).name}`")
    if scope.get("commit"):
        w(f"- **{t['commit']}:** `{scope['commit'][:12]}`" + (f" ({t['branch']} `{scope.get('branch')}`)" if scope.get("branch") else ""))
        if scope.get("dirty_files"):
            w(f"- **{t['dirty']}:** {scope['dirty_files']}")
    else:
        w(f"- **{t['commit']}:** {t['nogit']}")
    w(f"- **{t['generated']}:** {document.get('generated_at', '')}")
    w(f"- **{t['files']}:** {summary.get('file_count', ev.get('file_count', ''))}")
    stack = (ev.get("stack") or {}).get("detected") or []
    w(f"- **{t['stack']}:** {', '.join(stack) if stack else t['none']}")
    run = [r["rule_id"] for r in selection if r.get("run")]
    w(f"- **{t['rules']}:** {', '.join(run) if run else t['none']}")
    skipped = [r for r in selection if not r.get("run")]
    if skipped:
        w(f"- **{t['skipped']}:** " + "; ".join(f"{r['rule_id']} ({r['reason']})" for r in skipped))
    w("")
    w(f"## {t['s_method']}")
    w("")
    tools = scope.get("tools") or {}
    tool_txt = ", ".join(f"{k} {v or t['tool_missing']}" for k, v in tools.items()) or t["none"]
    w(t["method_text"].format(ver=document.get("thanhtra_version", ""), tools=tool_txt))
    w("")
    triage_model = (document.get("triage") or {}).get("model") if isinstance(document.get("triage"), dict) else None
    reader = document.get("reader") or (f"LLM triage: {triage_model}" if triage_model else None)
    w(f"- **{t['reader']}:** {reader or t['reader_none']}")
    w(f"- **{t['positioning']}:** {cat.POSITIONING.get(lang, cat.POSITIONING['vi'])}")
    w("")

    by_sev = Counter(f["severity"] for f in certain)
    sev_line = " · ".join(f"{t['sev_names'][s]} {by_sev[s]}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if by_sev.get(s))
    w(f"## {t['certain']} ({len(certain)})" + (f" — {sev_line}" if sev_line else ""))
    w("")
    if not certain:
        w(t["certain_none"])
        w("")
    else:
        w(t["certain_note"])
        if not tiers.get("certain_target_met", True):
            w("")
            w(f"> {t['over_target']}")
        w("")
        w(f"| # | {t['id']} | {t['sev']} | {t['conf']} | {t['rule']} | {t['where']} | {t['what']} |")
        w("|---|---|---|---|---|---|---|")
        for i, f in enumerate(certain, 1):
            w(f"| {i} | `{finding_id(f)}` | {t['sev_names'].get(f['severity'], f['severity'])} | {cn[cat.confidence_of(f)]} | "
              f"`{f['rule_id']}` | `{_cell(f['path'])}:{f['line']}` | {_cell(f['title'])} |")
        w("")
        for i, f in enumerate(certain, 1):
            w(f"### [{i}] `{finding_id(f)}` {t['sev_names'].get(f['severity'], f['severity'])} — {f['rule_id']} — `{f['path']}:{f['line']}`")
            w("")
            w(f"**{t['what']}:** {f['title']}")
            w("")
            if f.get("evidence"):
                w(f"**{t['evidence']}:**")
                w("")
                w("```")
                w(str(f["evidence"]).replace("```", "'''"))
                w("```")
                w("")
            conf = cat.confidence_of(f)
            w(f"- **{t['conf']}:** {cn[conf]}. {cat.CONFIDENCE_HELP.get(lang, cat.CONFIDENCE_HELP['vi'])[conf]}")
            basis = cat.severity_basis(f, lang)
            if basis:
                w(f"- **{t['basis']}:** {t['sev_names'].get(f['severity'], f['severity'])}: {basis}.")
            w(f"- **{t['effort']}:** {en[cat.EFFORT.get(f['rule_id'], 'M')]}")
            w("")
            w(f"**{t['fix']}:** {f.get('fix', '')}")
            acc = cat.acceptance(f["rule_id"], lang)
            if acc:
                w("")
                w(f"**{t['accept']}:** {acc}")
            if f.get("source") and f["source"] != "thanhtra":
                w("")
                w(f"_{t['source']}: {f['source']}_")
            w("")

    vulns = ev.get("dependency_vulnerabilities") or []
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "MODERATE": 2, "LOW": 3}
    by_pkg: dict[tuple, dict] = {}
    for v in vulns:
        key = (v.get("package"), v.get("version"))
        row = by_pkg.setdefault(key, {"sev": None, "advs": [], "fix": set(), "source": v.get("source")})
        sev = str(v.get("severity") or "UNKNOWN").upper()
        if row["sev"] is None or order.get(sev, 9) < order.get(row["sev"], 9):
            row["sev"] = sev
        adv = v.get("advisory") or ", ".join(v.get("advisories") or [])
        if adv:
            row["advs"].append(str(adv))
        row["fix"].update(v.get("fix_versions") or [])
    rows = sorted(by_pkg.items(), key=lambda kv: (order.get(kv[1]["sev"], 9), str(kv[0][0])))
    w(f"## {t['deps']} ({len(rows)} {t['npkg']}, {len(vulns)} {t['nadv']})")
    w("")
    if not vulns:
        w(t["deps_none"])
    else:
        w(f"| {t['pkg']} | {t['ver']} | {t['sev']} | {t['adv']} | {t['fixv']} | {t['source']} |")
        w("|---|---|---|---|---|---|")
        for (pkg, ver), row in rows[:60]:
            advs = row["advs"]
            shown = ", ".join(advs[:3]) + (f" (+{len(advs) - 3})" if len(advs) > 3 else "")
            fix = ", ".join(sorted(row["fix"])[-2:]) or "—"
            w(f"| `{_cell(pkg)}` | {_cell(ver)} | {_cell(row['sev'])} | {_cell(shown)[:140]} | {_cell(fix)} | "
              f"{_cell(row['source'])} |")
        if len(rows) > 60:
            w(f"| … | +{len(rows) - 60} | | | | |")
    w("")

    _threat_model(w, t, document, ev)
    _not_checked(w, t, ev)
    _retest(w, t, document, certain)

    recs = [f for f in ev.get("suspect_findings") or [] if cat.confidence_of(f) == "recommendation"]
    if recs:
        w(f"## {t['recs']}")
        w("")
        for f in recs:
            w(f"- `{finding_id(f)}` `{_cell(f['path'])}:{f['line']}`: {f['title']}. {f.get('fix', '')}")
        w("")

    hotspots = ev.get("hotspots_by_rule") or {}
    w(f"## {t['appendix']}")
    w("")
    w(t["appendix_note"])
    w("")
    sus = ev.get("suspect_findings") or []
    if sus:
        w(f"| {t['rule']} | {t['where']} | {t['what']} |")
        w("|---|---|---|")
        for f in sus[:40]:
            w(f"| `{f['rule_id']}` | `{_cell(f['path'])}:{f['line']}` | {_cell(f['title'])} |")
        if len(sus) > 40:
            w(f"| … | +{len(sus) - 40} | |")
        w("")
    w(f"| {t['rule']} | {t['count']} | {t['top']} |")
    w("|---|---|---|")
    for rule_id, items in sorted(hotspots.items(), key=lambda kv: -len(kv[1])):
        if not items:
            continue
        ex = ", ".join(f"`{_cell(i['path'])}:{i['line']}`" for i in items[:appendix_examples])
        w(f"| `{rule_id}` | {len(items)} | {ex} |")
    w("")

    w("---")
    w("")
    w(f"_{t['disclaimer']}_")
    w("")
    return "\n".join(out)


def _threat_model(w, t: dict, document: dict, ev: dict) -> None:
    surf = ev.get("attack_surface") or {}
    w(f"## {t['s_threat']}")
    w("")
    ctx = (document.get("context") or "").strip()
    if ctx:
        w(f"**{t['ctx']}:**")
        w("")
        for line in ctx.splitlines()[:30]:
            w(f"> {line}" if line.strip() else ">")
        w("")
    else:
        w(f"_{t['ctx_none']}_")
        w("")

    def lst(items: list[str], limit: int = 12) -> str:
        shown = ", ".join(f"`{_cell(i)}`" for i in items[:limit])
        return shown + (f" (+{len(items) - limit})" if len(items) > limit else "") if items else t["none"]

    w(f"**{t['assets']}**")
    w("")
    no_rls = set(surf.get("tables_without_rls") or [])
    tables = [f"{x} ({t['no_rls']})" if x in no_rls else x for x in surf.get("tables") or []]
    w(f"- {t['tables']}: {lst(tables)}")
    w(f"- {t['server_secrets']}: {lst(surf.get('server_env_names') or [])}")
    w("")
    w(f"**{t['entries']}**")
    w("")
    w(f"- {t['routes']}: {len(surf.get('route_handlers') or [])}; {t['actions']}: {len(surf.get('server_actions') or [])}")
    w(f"- {t['client_db']}: {lst(surf.get('client_db_files') or [], 8)}")
    w(f"- {t['agent_files']}: {lst(surf.get('agent_config_files') or [], 8)}")
    w("")
    w(f"**{t['boundaries']}**")
    w("")
    stack = set((ev.get("stack") or {}).get("detected") or [])
    if "supabase" in stack:
        w(f"- {t['b_browser']}")
    if surf.get("route_handlers") or surf.get("server_actions"):
        w(f"- {t['b_server']}")
    if any("SERVICE_ROLE" in n for n in (surf.get("server_env_names") or []) + (surf.get("public_env_names") or [])):
        w(f"- {t['b_service']}")
    w(f"- {t['b_dev']}")
    w("")


def _not_checked(w, t: dict, ev: dict) -> None:
    w(f"## {t['s_notchecked']}")
    w("")
    w(t["asvs_intro"])
    w("")
    w(f"| {t['chapter']} | {t['status']} | {t['how']} |")
    w("|---|---|---|")
    for code, name, status, how in ASVS_CHAPTERS:
        w(f"| {code} {name} | {t['st_' + status]} | {_cell(how) or '—'} |")
    w("")
    gaps = list(ev.get("audit_gaps") or []) + list(ev.get("sast_gaps") or []) + list(ev.get("tool_gaps") or [])
    if gaps:
        w(f"**{t['gaps']}**")
        w("")
        for g in gaps:
            w(f"- {g}")
        w("")


def classify_retest(document: dict, certain: list[dict]) -> list[tuple[str, dict, str]]:
    """Compare with ``document['previous_scan']``. Returns (state, finding, note) rows.

    state: fixed | partial | notfixed | unknown | new. Partial = the old finding is gone
    but the same rule still reports something in the same file (e.g. fewer tables open).
    Unknown = absence or presence proves nothing: the rule did not run this time ("rule"),
    the finding depends on settings outside the code and is still in the code ("config"), or,
    with a canonical findings document (``document['findings_doc']``), the finding came from
    the AI reading and the machine cannot re-check it ("manual"). Items the document lists as
    rejected (false positives) are left out on both sides.
    """
    prev = document.get("previous_scan") or {}
    fdoc = document.get("findings_doc") or {}
    rejected = {r.get("id") for r in fdoc.get("rejected") or []}
    before = {finding_id(f): f for f in prev.get("certain_findings") or [] if finding_id(f) not in rejected}
    now = {finding_id(f): f for f in certain if finding_id(f) not in rejected}
    ev = document.get("evidence") or {}
    skipped = {r["rule_id"] for r in ev.get("rule_selection") or [] if not r.get("run")}
    rows: list[tuple[str, dict, str]] = []
    matched_new: set[str] = set()
    for fid, f in sorted(before.items()):
        if fid in now:
            if cat.confidence_of(now[fid]) == "config":
                rows.append(("unknown", now[fid], "config"))
            else:
                rows.append(("notfixed", f, ""))
            continue
        same = [nid for nid, n in now.items() if nid not in before and nid not in matched_new
                and n["rule_id"] == f["rule_id"]
                and n["path"] == f["path"]]
        if same:
            matched_new.update(same)
            rows.append(("partial", now[same[0]], fid))
        elif f["rule_id"] in skipped and f.get("source", "thanhtra") == "thanhtra":
            rows.append(("unknown", f, "rule"))
        else:
            rows.append(("fixed", f, ""))
    for nid, n in sorted(now.items()):
        if nid not in before and nid not in matched_new:
            rows.append(("new", n, ""))
    for item in fdoc.get("findings") or []:
        if item.get("id") in before or item.get("id") in now:
            continue
        path, _, line = str(item.get("location", "")).partition(":")
        rows.append(("unknown", {"rule_id": item.get("rule", ""), "severity": item.get("severity", ""),
                                 "path": path, "line": line, "title": item.get("id", ""), "_id": item.get("id")},
                     "manual"))
    # A re-read by the reviewer (``document['retest_review']``: id -> {state, note, ...}) settles
    # rows the machine could not, and may add new items the machine did not see.
    review = document.get("retest_review") or {}
    if review:
        out: list[tuple[str, dict, str]] = []
        for state, f, note in rows:
            rid = f.get("_id") or finding_id(f)
            entry = review.get(rid)
            if entry and entry.get("state") in RETEST_STATES and state in ("unknown", "notfixed", "fixed"):
                out.append((entry["state"], f, "review:" + str(entry.get("note", ""))))
            else:
                out.append((state, f, note))
        seen = {f.get("_id") or finding_id(f) for _, f, _ in out}
        for rid, entry in review.items():
            if rid not in seen and entry.get("state") in RETEST_STATES:
                path, _, line = str(entry.get("location", "")).partition(":")
                out.append((entry["state"], {"rule_id": entry.get("rule", ""), "severity": entry.get("severity", ""),
                                             "path": path, "line": line, "title": rid, "_id": rid},
                            "review:" + str(entry.get("note", ""))))
        rows = out
    return rows


RETEST_STATES = ("fixed", "partial", "notfixed", "unknown", "new")


def _retest_table(w, t: dict, rows: list[tuple[str, dict, str]]) -> None:
    names = {"fixed": t["fixed"], "partial": t["partial"], "notfixed": t["notfixed"], "unknown": t["unknown"],
             "new": t["new"]}
    w(f"| {t['id']} | {t['sev']} | {t['rule']} | {t['where']} | {t['state']} |")
    w("|---|---|---|---|---|")
    for state, f, note in rows:
        extra = ""
        if note.startswith("review:"):
            extra = f": {t['reviewed']} {note[7:]}" if note[7:] else ""
        elif state == "partial":
            extra = f" (← `{note}`)"
        elif state == "unknown":
            extra = ": " + t.get(f"unknown_why_{note}", t["unknown_why_rule"])
        w(f"| `{f.get('_id') or finding_id(f)}` | {t['sev_names'].get(f['severity'], f['severity'])} | `{f['rule_id']}` | "
          f"`{_cell(f['path'])}" + (f":{f['line']}" if f.get("line") else "") + f"` | {names[state]}{extra} |")
    w("")


def _retest(w, t: dict, document: dict, certain: list[dict]) -> None:
    w(f"## {t['s_retest']}")
    w("")
    prev = document.get("previous_scan")
    if not prev:
        w(t["retest_how"])
        w("")
        return
    w(f"{t['prev_scan']} {prev.get('generated_at', '')}" + (f" (`{str(prev.get('commit'))[:12]}`)" if prev.get("commit") else ""))
    w("")
    w(t["retest_legend"])
    w("")
    _retest_table(w, t, classify_retest(document, certain))


def render_retest(document: dict, lang: str = "vi") -> str:
    """Report C: re-test after fixes, standalone."""
    t = STRINGS.get(lang, STRINGS["vi"])
    ev = document.get("evidence") or {}
    certain = ev.get("certain_findings") or []
    prev = document.get("previous_scan")
    out: list[str] = []
    w = out.append
    w(f"# {t['retest_title']}")
    w("")
    if not prev:
        w(t["retest_need_prev"])
        return "\n".join(out) + "\n"
    scope = ev.get("scope") or {}
    w(f"- **{t['scanned']}:** `{Path(str(document.get('root', '') or '.')).name}`")
    w(f"- **{t['prev_scan']}:** {prev.get('generated_at', '')}" + (f" (`{str(prev.get('commit'))[:12]}`)" if prev.get("commit") else ""))
    w(f"- **{t['generated']}:** {document.get('generated_at', '')}" + (f" (`{scope['commit'][:12]}`)" if scope.get("commit") else ""))
    w("")
    rows = classify_retest(document, certain)
    counts = Counter(state for state, _, _ in rows)
    names = {"fixed": t["fixed"], "partial": t["partial"], "notfixed": t["notfixed"], "unknown": t["unknown"],
             "new": t["new"]}
    w(f"## {t['retest_summary']}")
    w("")
    w("| " + " | ".join(names[s] for s in RETEST_STATES) + f" | {t['total']} |")
    w("|" + "---|" * (len(RETEST_STATES) + 1))
    w("| " + " | ".join(str(counts.get(s, 0)) for s in RETEST_STATES) + f" | {len(rows)} |")
    w("")
    w(t["retest_legend"])
    w("")
    _retest_table(w, t, rows)
    w("---")
    w("")
    w(f"_{cat.POSITIONING.get(lang, cat.POSITIONING['vi'])}_")
    w("")
    return "\n".join(out)


OWNER_STRINGS = {
    "vi": {
        "title": "Báo cáo bảo mật cho chủ app",
        "app": "App", "date": "Ngày kiểm", "version": "Bản đã kiểm",
        "verdict": "Kết luận",
        "v_block": "**Chưa nên ra mắt** khi còn lỗi Nghiêm trọng hoặc Cao chưa sửa: các lỗi này để người ngoài xem hoặc đổi dữ liệu không phải của họ, hoặc dùng khóa của app.",
        "v_medium": "Không thấy lỗi Nghiêm trọng hay Cao trong phạm vi đã kiểm. Có thể ra mắt; nên sửa các lỗi Trung bình sớm.",
        "v_clear": "Không thấy lỗi chặn ra mắt trong phạm vi đã kiểm (xem «Phạm vi và giới hạn»).",
        "v_config": "Một số lỗi ghi «Tuỳ cấu hình»: cần chủ app hoặc lập trình viên xem trang quản trị để biết lỗi có thật hay không.",
        "tally": "Số lỗi theo mức", "level": "Mức", "count": "Số lỗi",
        "first": "Việc làm trước",
        "places": "ở {n} chỗ", "place1": "ở 1 chỗ",
        "conseq": "Hậu quả", "fix": "Việc cần sửa", "conf": "Độ chắc chắn", "effort": "Công sức",
        "mixed": "Cùng loại nhưng khác mức vì",
        "ids": "Mã để tra trong bản kỹ thuật (B)",
        "recs": "Khuyến nghị (không phải lỗ hổng, không tính vào số lỗi)",
        "deps_n": "{n} thư viện",
        "scope": "Phạm vi và giới hạn",
        "scope_checked": "Đã kiểm: mã nguồn ở bản ghi trên, gồm cấu hình và file SQL trong repo.",
        "scope_not": "Chưa kiểm: cài đặt trên trang quản trị (Supabase, Vercel…), app đang chạy thật, và các phần: {chapters}.",
        "conf_legend": "Độ chắc chắn nghĩa là",
        "retest": "Sửa xong, gửi lại bản mới: Thanh Tra so với lần này và ghi từng lỗi là đã sửa, sửa một phần, chưa sửa, hay mới (bản C).",
        "none": "Không có.",
        "sev_names": {"CRITICAL": "Nghiêm trọng", "HIGH": "Cao", "MEDIUM": "Trung bình", "LOW": "Thấp"},
    },
    "en": {
        "title": "Security report for the app owner",
        "app": "App", "date": "Checked on", "version": "Version checked",
        "verdict": "Verdict",
        "v_block": "**Do not launch yet** while Critical or High findings remain unfixed: they let outsiders see or change data that is not theirs, or use the app's keys.",
        "v_medium": "No Critical or High findings in what was checked. Launch is possible; fix the Medium findings soon.",
        "v_clear": "Nothing that blocks launch in what was checked (see 'Scope and limits').",
        "v_config": "Some findings say 'Depends on configuration': someone must look at the dashboard to know whether they are real.",
        "tally": "Findings by severity", "level": "Severity", "count": "Findings",
        "first": "Do these first",
        "places": "in {n} places", "place1": "in 1 place",
        "conseq": "What can happen", "fix": "What to fix", "conf": "Confidence", "effort": "Effort",
        "mixed": "Same kind, different severity because",
        "ids": "IDs to look up in the technical report (B)",
        "recs": "Recommendations (not vulnerabilities, not counted)",
        "deps_n": "{n} libraries",
        "scope": "Scope and limits",
        "scope_checked": "Checked: the source code at the version above, including config and SQL files in the repo.",
        "scope_not": "Not checked: dashboard settings (Supabase, Vercel…), the running app, and: {chapters}.",
        "conf_legend": "What confidence means",
        "retest": "After fixing, send the new version: Thanh Tra compares it with this one and marks each finding fixed, partly fixed, not fixed or new (report C).",
        "none": "None.",
        "sev_names": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"},
    },
}


def owner_groups(ev: dict, lang: str) -> list[dict]:
    """One item per rule (+ one for dependencies), severity = worst of its findings."""
    groups: dict[tuple[str, str], dict] = {}
    for f in ev.get("certain_findings") or []:
        key = (f["rule_id"], cat.confidence_of(f))  # never blur "visible in code" with "depends on config"
        groups.setdefault(key, {"findings": []})["findings"].append(f)
    out = []
    for (rule_id, conf), g in groups.items():
        fs = g["findings"]
        sev = min((f["severity"] for f in fs), key=lambda s: cat.SEV_ORDER.get(s, 9))
        out.append({"rule_id": rule_id, "severity": sev, "confidence": conf, "findings": fs,
                    "severities": sorted({f["severity"] for f in fs}, key=lambda s: cat.SEV_ORDER.get(s, 9))})
    vulns = ev.get("dependency_vulnerabilities") or []
    if vulns:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "MODERATE": 2, "LOW": 3}
        worst = min((str(v.get("severity") or "LOW").upper() for v in vulns), key=lambda s: order.get(s, 9))
        worst = "MEDIUM" if worst == "MODERATE" else (worst if worst in cat.SEV_ORDER else "MEDIUM")
        pkgs = {(v.get("package"), v.get("version")) for v in vulns}
        out.append({"rule_id": "OUTDATED-DEPENDENCY", "severity": worst, "confidence": "evident",
                    "findings": [], "packages": len(pkgs), "severities": [worst]})
    out.sort(key=lambda g: (cat.SEV_ORDER.get(g["severity"], 9), g["confidence"] != "evident"))
    return out


def render_owner(document: dict, lang: str = "vi") -> str:
    """Report A: for the app owner. Plain language, no code, 2-4 pages."""
    t = OWNER_STRINGS.get(lang, OWNER_STRINGS["vi"])
    cn = cat.CONFIDENCE_NAMES.get(lang, cat.CONFIDENCE_NAMES["vi"])
    ch = cat.CONFIDENCE_HELP.get(lang, cat.CONFIDENCE_HELP["vi"])
    en = cat.EFFORT_NAMES.get(lang, cat.EFFORT_NAMES["vi"])
    ev = document.get("evidence") or {}
    scope = ev.get("scope") or {}
    groups = owner_groups(ev, lang)
    out: list[str] = []
    w = out.append

    w(f"# {t['title']}")
    w("")
    w(f"- **{t['app']}:** {Path(str(document.get('root', '') or '.')).name}")
    w(f"- **{t['date']}:** {str(document.get('generated_at', ''))[:10]}")
    if scope.get("commit"):
        w(f"- **{t['version']}:** `{scope['commit'][:12]}`")
    w("")

    sevs = Counter()
    for g in groups:
        sevs[g["severity"]] += max(len(g["findings"]), 1) if g["rule_id"] != "OUTDATED-DEPENDENCY" else 1
    w(f"## {t['verdict']}")
    w("")
    if sevs.get("CRITICAL") or sevs.get("HIGH"):
        w(t["v_block"])
    elif sevs.get("MEDIUM"):
        w(t["v_medium"])
    else:
        w(t["v_clear"])
    if any(g["confidence"] == "config" for g in groups):
        w("")
        w(t["v_config"])
    w("")
    w(f"| {t['level']} | {t['count']} |")
    w("|---|---:|")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        w(f"| {cat.SEV_ICON[s]} {t['sev_names'][s]} | {sevs.get(s, 0)} |")
    w("")

    if groups:
        w(f"**{t['first']}:**")
        w("")
        for i, g in enumerate(groups[:3], 1):
            w(f"{i}. {cat.plain(g['rule_id'], lang)['name']}: {cat.plain(g['rule_id'], lang)['fix'].split('. ')[0].rstrip('.')}.")
        w("")

    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        items = [g for g in groups if g["severity"] == s]
        if not items:
            continue
        w(f"## {cat.SEV_ICON[s]} {t['sev_names'][s]}")
        w("")
        for g in items:
            p = cat.plain(g["rule_id"], lang)
            if g["rule_id"] == "OUTDATED-DEPENDENCY":
                where = t["deps_n"].format(n=g["packages"])
            else:
                n = len(g["findings"])
                where = t["place1"] if n == 1 else t["places"].format(n=n)
            label = p["name"] + (f" ({cn[g['confidence']].lower()})" if g["confidence"] != "evident" else "")
            w(f"### {label} ({where})")
            w("")
            w(f"- **{t['conf']}:** {cn[g['confidence']]}")
            w(f"- **{t['effort']}:** {en[cat.EFFORT.get(g['rule_id'], 'M')]}")
            if len(g["severities"]) > 1:
                reasons = "; ".join(f"{t['sev_names'][sv]}: {cat.severity_basis({'rule_id': g['rule_id'], 'severity': sv}, lang)}"
                                    for sv in g["severities"])
                w(f"- **{t['mixed']}:** {reasons}.")
            w("")
            w(f"**{t['conseq']}:** {p['consequence']}")
            w("")
            w(f"**{t['fix']}:** {p['fix']}")
            if g["findings"]:
                w("")
                w(f"_{t['ids']}: " + ", ".join(f"`{finding_id(f)}`" for f in g["findings"][:8])
                  + (f" (+{len(g['findings']) - 8})" if len(g["findings"]) > 8 else "") + "_")
            w("")

    recs = [f for f in ev.get("suspect_findings") or [] if cat.confidence_of(f) == "recommendation"]
    if recs:
        w(f"## {t['recs']}")
        w("")
        seen = set()
        for f in recs:
            p = cat.plain(f["rule_id"], lang)
            if f["rule_id"] in seen:
                continue
            seen.add(f["rule_id"])
            w(f"- **{p['name']}.** {p['fix']}")
        w("")

    w(f"## {t['scope']}")
    w("")
    w(f"- {cat.POSITIONING.get(lang, cat.POSITIONING['vi'])}")
    w(f"- {t['scope_checked']}")
    not_checked = [ASVS_VI.get(code, name) if lang == "vi" else name
                   for code, name, status, _ in ASVS_CHAPTERS if status == "none"]
    w(f"- {t['scope_not'].format(chapters=', '.join(not_checked))}")
    w(f"- {t['retest']}")
    w("")
    w(f"**{t['conf_legend']}:**")
    w("")
    for c in cat.CONFIDENCE_LEVELS:
        w(f"- **{cn[c]}:** {ch[c]}")
    w("")
    return "\n".join(out)
