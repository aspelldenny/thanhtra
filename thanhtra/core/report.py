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
    },
}


def _cell(text: object) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(document: dict, lang: str = "vi", appendix_examples: int = 3) -> str:
    t = STRINGS.get(lang, STRINGS["vi"])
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
        w(f"| # | {t['id']} | {t['sev']} | {t['rule']} | {t['where']} | {t['what']} |")
        w("|---|---|---|---|---|---|")
        for i, f in enumerate(certain, 1):
            w(f"| {i} | `{finding_id(f)}` | {t['sev_names'].get(f['severity'], f['severity'])} | `{f['rule_id']}` | "
              f"`{_cell(f['path'])}:{f['line']}` | {_cell(f['title'])} |")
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
            w(f"**{t['fix']}:** {f.get('fix', '')}")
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


def _retest(w, t: dict, document: dict, certain: list[dict]) -> None:
    w(f"## {t['s_retest']}")
    w("")
    prev = document.get("previous_scan")
    if not prev:
        w(t["retest_how"])
        w("")
        return
    before = {finding_id(f): f for f in prev.get("certain_findings") or []}
    now = {finding_id(f): f for f in certain}
    w(f"{t['prev_scan']} {prev.get('generated_at', '')}" + (f" (`{str(prev.get('commit'))[:12]}`)" if prev.get("commit") else ""))
    w("")
    w(f"| {t['id']} | {t['rule']} | {t['where']} | {t['state']} |")
    w("|---|---|---|---|")
    for fid, f in sorted(before.items()):
        state = t["still"] if fid in now else t["fixed"]
        w(f"| `{fid}` | `{f['rule_id']}` | `{_cell(f['path'])}` | {state} |")
    for fid, f in sorted(now.items()):
        if fid not in before:
            w(f"| `{fid}` | `{f['rule_id']}` | `{_cell(f['path'])}:{f['line']}` | {t['new']} |")
    w("")
