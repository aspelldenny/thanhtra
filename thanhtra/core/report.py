"""Render a scan document as a readable two-tier Markdown report (vi / en).

Main report = CERTAIN tier only (definite evidence, counted).
Appendix   = SUSPECT tier (keyword hotspots, never counted) + coverage gaps.
Secret values never appear: evidence strings are already masked upstream.
"""

from __future__ import annotations

from pathlib import Path

from collections import Counter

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

    w(f"# {t['title']}")
    w("")
    # Only the folder name: a report is handed to clients, the local path leaks the scanner's username.
    w(f"- **{t['scanned']}:** `{Path(str(document.get('root', '') or '.')).name}`")
    w(f"- **{t['generated']}:** {document.get('generated_at', '')}")
    stack = (ev.get("stack") or {}).get("detected") or []
    w(f"- **{t['stack']}:** {', '.join(stack) if stack else t['none']}")
    run = [r["rule_id"] for r in selection if r.get("run")]
    w(f"- **{t['rules']}:** {', '.join(run) if run else t['none']}")
    skipped = [r for r in selection if not r.get("run")]
    if skipped:
        w(f"- **{t['skipped']}:** " + "; ".join(f"{r['rule_id']} ({r['reason']})" for r in skipped))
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
        w(f"| # | {t['sev']} | {t['rule']} | {t['where']} | {t['what']} |")
        w("|---|---|---|---|---|")
        for i, f in enumerate(certain, 1):
            w(f"| {i} | {t['sev_names'].get(f['severity'], f['severity'])} | `{f['rule_id']}` | "
              f"`{_cell(f['path'])}:{f['line']}` | {_cell(f['title'])} |")
        w("")
        for i, f in enumerate(certain, 1):
            w(f"### [{i}] {t['sev_names'].get(f['severity'], f['severity'])} — {f['rule_id']} — `{f['path']}:{f['line']}`")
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

    gaps = list(ev.get("audit_gaps") or []) + list(ev.get("sast_gaps") or []) + list(ev.get("tool_gaps") or [])
    if gaps:
        w(f"## {t['gaps']}")
        w("")
        for g in gaps:
            w(f"- {g}")
        w("")

    w("---")
    w("")
    w(f"_{t['disclaimer']}_")
    w("")
    return "\n".join(out)
