"""Canonical findings document (``thanhtra-findings/v1``) and the reports rendered from it.

One JSON file is the single source for report A (app owner) and report B (developer /
agent). ``verify`` re-reads A, B and the JSON with plain code (no model) and fails on
any drift: missing or duplicated IDs, tallies that do not match the data, broken group
mapping, internal notes left in a client copy, unmasked secrets, findings without
acceptance criteria.

Shape::

    {"schema": "thanhtra-findings/v1", "lang": "vi", "app": "...",
     "scope": {"commit", "thanhtra_version", "checked_on", "files_in_scope", "files_processed",
               "files_skipped": [{"count", "reason"}], "steps": [{"name", "status", "note"}],
               "method": ["..."], "not_checked": ["..."]},
     "groups": [{"id", "title", "severity", "confidence", "effort", "consequence", "fix",
                 "severity_note"?, "confidence_note"?}],
     "findings": [{"id", "group", "rule", "severity", "confidence", "effort", "location",
                   "evidence", "basis", "fix", "acceptance", "machine_ids": [...], "confidence_note"?}],
     "rejected": [{"id", "rule", "location", "reason"}],
     "internal_notes": ["never rendered"]}
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from thanhtra.core import report_catalog as cat

SCHEMA = "thanhtra-findings/v1"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
OWNER_WORD_BUDGET = 1800  # report A: 2-4 pages
INTERNAL_MARKERS = ("Ghi chú nội bộ", "không gửi khách", "Internal note", "do not send to the client", "internal_notes")

LABELS = {
    "vi": {
        "title_a": "Báo cáo bảo mật cho chủ app", "title_b": "Báo cáo kỹ thuật",
        "sub_a": "Bản A, dành cho chủ app không cần biết code. Bản kỹ thuật cho lập trình viên là bản B, tra theo mã `TT-…`.",
        "sub_b": "Bản B, dành cho lập trình viên hoặc agent sửa lỗi. Bản cho chủ app là bản A, cùng mã `TT-…`.",
        "counting": "Cách đếm: **{x} mục kỹ thuật, gộp thành {y} nhóm vấn đề.** Bản A đếm theo nhóm; bản B liệt kê từng mục.",
        "date": "Ngày kiểm", "method": "Cách kiểm",
        "verdict": "Kết luận",
        "v_block": "**Chưa nên ra mắt** khi còn các nhóm Nghiêm trọng hoặc Cao bên dưới.",
        "v_medium": "Không thấy nhóm Nghiêm trọng hay Cao trong phạm vi đã kiểm; nên sửa các nhóm Trung bình sớm.",
        "v_clear": "Không thấy vấn đề chặn ra mắt trong phạm vi đã kiểm.",
        "v_config": "**{n} vấn đề phụ thuộc cấu hình, trong đó {m} nghiêm trọng.** Có xảy ra thật hay không còn tuỳ cài đặt nằm ngoài code (trang quản trị, biến môi trường, các bản đã build); lập trình viên cần xem để chốt.",
        "by_sev": "Theo mức nặng (số nhóm)", "by_conf": "Theo độ chắc chắn (số nhóm)",
        "level": "Mức", "conf": "Độ chắc chắn", "groups_n": "Số nhóm", "items_n": "Số mục",
        "first": "Ba việc làm trước",
        "legend": "Đọc độ chắc chắn và công sức",
        "effort_note": "Công sức Nhỏ / Vừa / Lớn là ước lượng tương đối cho lập trình viên, không phải hẹn ngày xong.",
        "conseq": "Hậu quả", "fix": "Việc cần sửa", "effort": "Công sức", "ids": "Mã",
        "why_sev": "Vì sao mức này", "why_conf": "Vì sao độ chắc chắn này",
        "recs": "Khuyến nghị (không phải lỗ hổng, không tính vào số lỗi)",
        "scope": "Phạm vi và giới hạn",
        "commit": "Commit đã kiểm", "version": "Phiên bản Thanh Tra",
        "files": "File trong phạm vi: {a}; đã xử lý: {b}",
        "skipped": "Bỏ qua", "steps": "Các bước", "not_checked": "Chưa kiểm",
        "st": {"done": "xong", "partial": "chưa xong hết", "not_done": "chưa làm"},
        "pending": "Bước chưa làm", "details_in_b": "Giải thích đầy đủ từng mục nằm ở bản B.",
        "group_notes": "Ghi chú theo nhóm (lý do độ chắc chắn và mức nặng)",
        "retest": "Kiểm lại sau khi sửa: gửi bản đã sửa, Thanh Tra so với lần này (bản C).",
        "summary": "Bảng tổng", "rejected": "Đã loại khi duyệt (báo nhầm)", "reason": "Lý do loại",
        "details": "Chi tiết", "where": "Vị trí", "evidence": "Bằng chứng (đã che giá trị bí mật)",
        "basis": "Cơ sở xếp mức", "accept": "Tiêu chí nghiệm thu", "rule": "Luật", "group": "Nhóm",
        "sev": "Mức",
        "sev_names": {"CRITICAL": "Nghiêm trọng", "HIGH": "Cao", "MEDIUM": "Trung bình", "LOW": "Thấp"},
    },
    "en": {
        "title_a": "Security report for the app owner", "title_b": "Technical report",
        "sub_a": "Report A, for the app owner; no code knowledge needed. The developer report is B, cross-referenced by `TT-…` IDs.",
        "sub_b": "Report B, for the developer or fixing agent. The owner report is A, same `TT-…` IDs.",
        "counting": "How we count: **{x} technical items, grouped into {y} issues.** Report A counts issues; report B lists every item.",
        "date": "Checked on", "method": "Method",
        "verdict": "Verdict",
        "v_block": "**Do not launch yet** while the Critical or High issues below remain.",
        "v_medium": "No Critical or High issues in what was checked; fix the Medium ones soon.",
        "v_clear": "Nothing that blocks launch in what was checked.",
        "v_config": "**{n} issues depend on configuration, {m} of them critical.** Whether they are real depends on settings outside the code (dashboard, environment, past builds); a developer must look to settle them.",
        "by_sev": "By severity (issues)", "by_conf": "By confidence (issues)",
        "level": "Severity", "conf": "Confidence", "groups_n": "Issues", "items_n": "Items",
        "first": "Do these three first",
        "legend": "Reading confidence and effort",
        "effort_note": "Effort Small / Medium / Large is a relative estimate for the developer, not a delivery date.",
        "conseq": "What can happen", "fix": "What to fix", "effort": "Effort", "ids": "IDs",
        "why_sev": "Why this severity", "why_conf": "Why this confidence",
        "recs": "Recommendations (not vulnerabilities, not counted)",
        "scope": "Scope and limits",
        "commit": "Commit checked", "version": "Thanh Tra version",
        "files": "Files in scope: {a}; processed: {b}",
        "skipped": "Skipped", "steps": "Steps", "not_checked": "Not checked",
        "st": {"done": "done", "partial": "not fully done", "not_done": "not done"},
        "pending": "Steps not done", "details_in_b": "Full reasoning for every item is in report B.",
        "group_notes": "Notes per issue (why this confidence and severity)",
        "retest": "Re-test after fixes: send the fixed version; Thanh Tra compares it with this one (report C).",
        "summary": "Summary", "rejected": "Rejected during review (false positives)", "reason": "Why rejected",
        "details": "Details", "where": "Location", "evidence": "Evidence (secret values masked)",
        "basis": "Why this severity", "accept": "Acceptance criteria", "rule": "Rule", "group": "Issue",
        "sev": "Severity",
        "sev_names": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"},
    },
}

SEV_ICON = cat.SEV_ICON


def _labels(doc: dict) -> dict:
    return LABELS.get(doc.get("lang", "vi"), LABELS["vi"])


def _worst(sevs) -> str:
    return min(sevs, key=lambda s: cat.SEV_ORDER.get(s, 9))


def counted_groups(doc: dict) -> list[dict]:
    """Groups that count as issues (recommendations are listed separately)."""
    return [g for g in doc.get("groups") or [] if g.get("confidence") != "recommendation"]


def findings_of(doc: dict, gid: str) -> list[dict]:
    return [f for f in doc.get("findings") or [] if f.get("group") == gid]


# ----------------------------------------------------------------------------- build

def build_from_scan(scan: dict, lang: str = "vi") -> dict:
    """Canonical document from a ``thanhtra scan --json`` result (machine findings only)."""
    from thanhtra import __version__
    from thanhtra.core.report import ASVS_CHAPTERS, finding_id

    ev = scan.get("evidence") or {}
    scope = ev.get("scope") or {}
    summary = scan.get("summary") or {}
    findings: list[dict] = []
    groups: dict[tuple[str, str], dict] = {}

    def add(f: dict, conf: str) -> None:
        key = (f["rule_id"], conf)
        if key not in groups:
            p = cat.plain(f["rule_id"], lang)
            groups[key] = {"id": f"G{len(groups) + 1}", "title": p["name"], "severity": f["severity"],
                           "confidence": conf, "effort": cat.EFFORT_NAMES[lang][cat.EFFORT.get(f["rule_id"], "M")],
                           "consequence": p["consequence"], "fix": p["fix"]}
        g = groups[key]
        g["severity"] = _worst([g["severity"], f["severity"]])
        fid = finding_id(f)
        findings.append({
            "id": fid, "group": g["id"], "rule": f["rule_id"], "severity": f["severity"], "confidence": conf,
            "effort": g["effort"], "location": f"{f['path']}:{f.get('line', '')}".rstrip(":"),
            "evidence": str(f.get("evidence") or f["title"])[:300], "basis": cat.severity_basis(f, lang) or f["title"],
            "fix": f.get("fix") or g["fix"], "acceptance": cat.acceptance(f["rule_id"], lang) or "",
            "machine_ids": [fid], "title": f["title"],
        })

    for f in ev.get("certain_findings") or []:
        add(f, cat.confidence_of(f))
    for f in ev.get("suspect_findings") or []:
        if cat.confidence_of(f) == "recommendation":
            add(f, "recommendation")
    vulns = ev.get("dependency_vulnerabilities") or []
    if vulns:
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "MODERATE": 2, "LOW": 3}
        worst = min((str(v.get("severity") or "LOW").upper() for v in vulns), key=lambda x: rank.get(x, 9))
        worst = "MEDIUM" if worst == "MODERATE" else (worst if worst in SEVERITIES else "MEDIUM")
        pkgs = sorted({f"{v.get('package')} {v.get('version')}" for v in vulns})
        add({"rule_id": "OUTDATED-DEPENDENCY", "severity": worst, "path": "dependencies", "line": "",
             "title": f"{len(pkgs)} dependency package(s) with published vulnerabilities",
             "evidence": ", ".join(pkgs[:8]) + (" …" if len(pkgs) > 8 else "")}, "evident")
    # Same rule at two confidence levels gives two groups: keep the titles apart for the owner.
    titles = [g["title"] for g in groups.values()]
    for g in groups.values():
        if titles.count(g["title"]) > 1:
            g["title"] = f"{g['title']} ({cat.CONFIDENCE_NAMES[lang][g['confidence']].lower()})"
    tool_gaps = list(ev.get("audit_gaps") or []) + list(ev.get("tool_gaps") or [])
    steps = [{"name": "thanhtra scan (checker tất định)" if lang == "vi" else "thanhtra scan (deterministic checkers)",
              "status": "done", "note": ""},
             {"name": "AI đọc mã theo luật (skill /thanhtra)" if lang == "vi" else "AI code reading (/thanhtra skill)",
              "status": "not_done", "note": ""},
             {"name": "Duyệt lại từng mục" if lang == "vi" else "Per-item review", "status": "not_done", "note": ""}]
    return {
        "schema": SCHEMA, "lang": lang, "app": Path(str(scan.get("root") or ".")).name,
        "scope": {
            "commit": (scope.get("commit") or "")[:12], "thanhtra_version": __version__,
            "checked_on": str(scan.get("generated_at", ""))[:10],
            "files_in_scope": ev.get("file_count", summary.get("file_count", 0)),
            "files_processed": ev.get("file_count", summary.get("file_count", 0)),
            "files_skipped": [{"count": 0, "reason": g} for g in tool_gaps],
            "steps": steps, "method": [cat.POSITIONING[lang]],
            "not_checked": [name for _, name, status, _ in ASVS_CHAPTERS if status == "none"],
        },
        "groups": list(groups.values()), "findings": findings, "rejected": [], "internal_notes": [],
    }


# ----------------------------------------------------------------------------- render

def _tally_tables(w, t: dict, doc: dict) -> None:
    groups = counted_groups(doc)
    sev = Counter(g["severity"] for g in groups)
    w(f"**{t['by_sev']}**")
    w("")
    w(f"| {t['level']} | {t['groups_n']} |")
    w("|---|---:|")
    for s in SEVERITIES:
        w(f"| {SEV_ICON[s]} {t['sev_names'][s]} | {sev.get(s, 0)} |")
    w("")
    cn = cat.CONFIDENCE_NAMES[doc.get("lang", "vi")]
    conf = Counter(g["confidence"] for g in groups)
    w(f"**{t['by_conf']}**")
    w("")
    w(f"| {t['conf']} | {t['groups_n']} |")
    w("|---|---:|")
    for c in ("evident", "config", "owner"):
        w(f"| {cn[c]} | {conf.get(c, 0)} |")
    w("")


def _scope(w, t: dict, doc: dict) -> None:
    sc = doc.get("scope") or {}
    w(f"## {t['scope']}")
    w("")
    for m in sc.get("method") or []:
        w(f"- {m}")
    w(f"- **{t['commit']}:** `{sc.get('commit') or '—'}`")
    w(f"- **{t['version']}:** {sc.get('thanhtra_version') or '—'}")
    w(f"- {t['files'].format(a=sc.get('files_in_scope', '—'), b=sc.get('files_processed', '—'))}")
    for s in sc.get("files_skipped") or []:
        w(f"- **{t['skipped']}:** " + (f"{s['count']} file: " if s.get("count") else "") + s.get("reason", ""))
    if sc.get("steps"):
        w(f"- **{t['steps']}:**")
        for st in sc["steps"]:
            note = f" ({st['note']})" if st.get("note") else ""
            w(f"  - {st['name']}: {t['st'].get(st.get('status'), st.get('status'))}{note}")
    if sc.get("not_checked"):
        w(f"- **{t['not_checked']}:** " + "; ".join(sc["not_checked"]))
    w(f"- {t['retest']}")
    w("")


def _first_sentence(text: str) -> str:
    """First sentence only (report A keeps one line; the full note lives in report B)."""
    m = re.search(r"(?<=[.!?])\s+(?=[A-ZÀ-Ỹ«(`*])", text)
    return text[:m.start()] if m else text


def _scope_short(w, t: dict, doc: dict) -> None:
    """Four lines for the owner: what was checked, how much, what was not done, what was not checked."""
    sc = doc.get("scope") or {}
    w(f"## {t['scope']}")
    w("")
    w(f"- **{t['commit']}:** `{(sc.get('commit') or '—')[:12]}` · **{t['version']}:** {sc.get('thanhtra_version') or '—'}")
    skipped = sum(int(x.get("count") or 0) for x in sc.get("files_skipped") or [])
    files = t["files"].format(a=sc.get("files_in_scope", "—"), b=sc.get("files_processed", "—"))
    w(f"- {files}" + (f"; {t['skipped'].lower()}: {skipped}" if skipped else ""))
    pending = [st["name"] for st in sc.get("steps") or [] if st.get("status") != "done"]
    if pending:
        w(f"- **{t['pending']}:** " + "; ".join(pending))
    if sc.get("not_checked"):
        w(f"- **{t['not_checked']}:** " + "; ".join(sc["not_checked"]))
    w("")


def render_owner_doc(doc: dict) -> str:
    t = _labels(doc)
    lang = doc.get("lang", "vi")
    cn = cat.CONFIDENCE_NAMES[lang]
    ch = cat.CONFIDENCE_HELP[lang]
    sc = doc.get("scope") or {}
    groups = counted_groups(doc)
    out: list[str] = []
    w = out.append
    w(f"# {t['title_a']}: {doc.get('app', '')}")
    w("")
    w(f"*{t['sub_a']}*")
    w("")
    w(f"- **{t['date']}:** {sc.get('checked_on', '')}")
    w(f"- **{t['method']}:** {cat.POSITIONING[lang]}")
    w("")
    w(t["counting"].format(x=len(doc.get("findings") or []), y=len(doc.get("groups") or [])))
    w("")
    w(f"## {t['verdict']}")
    w("")
    sevs = {g["severity"] for g in groups}
    w(t["v_block"] if sevs & {"CRITICAL", "HIGH"} else t["v_medium"] if "MEDIUM" in sevs else t["v_clear"])
    cfg = [g for g in groups if g["confidence"] == "config"]
    if cfg:
        w("")
        w(t["v_config"].format(n=len(cfg), m=sum(g["severity"] == "CRITICAL" for g in cfg)))
    w("")
    _tally_tables(w, t, doc)
    ordered = sorted(groups, key=lambda g: (cat.SEV_ORDER.get(g["severity"], 9), g["confidence"] != "evident"))
    if ordered:
        w(f"**{t['first']}:**")
        w("")
        for i, g in enumerate(ordered[:3], 1):
            w(f"{i}. {g['title']}.")
        w("")
    w(f"**{t['legend']}:**")
    w("")
    used = {g["confidence"] for g in doc.get("groups") or []}
    for c in cat.CONFIDENCE_LEVELS:
        if c in used:
            w(f"- **{cn[c]}:** {ch[c]}")
    w(f"- {t['effort_note']} {t['details_in_b']}")
    w("")
    n = 0
    for s in SEVERITIES:
        items = [g for g in ordered if g["severity"] == s]
        if not items:
            continue
        w("---")
        w("")
        w(f"## {SEV_ICON[s]} {t['sev_names'][s]}")
        w("")
        if s == "LOW":
            # Low issues: one line each.
            for g in items:
                n += 1
                ids = ", ".join(f["id"] for f in findings_of(doc, g["id"]))
                conf = "" if g["confidence"] == "evident" else f" *({cn[g['confidence']]})*"
                w(f"{n}. **{g['title']}**{conf}: {g['fix']} *{t['ids']}: {ids}*")
            w("")
            continue
        for g in items:
            n += 1
            ids = ", ".join(f["id"] for f in findings_of(doc, g["id"]))
            w(f"### {n}. {g['title']}")
            w(f"*{t['conf']}: {cn[g['confidence']]} · {t['effort']}: {g['effort']} · {t['ids']}: {ids}*")
            w("")
            w(f"**{t['conseq']}:** {g['consequence']}")
            w("")
            w(f"**{t['fix']}:** {g['fix']}")
            if g.get("confidence_note"):
                w("")
                w(f"*{t['why_conf']}:* {_first_sentence(g['confidence_note'])}")
            w("")
    recs = [g for g in doc.get("groups") or [] if g.get("confidence") == "recommendation"]
    if recs:
        w("---")
        w("")
        w(f"## {t['recs']}")
        w("")
        for g in recs:
            ids = ", ".join(f["id"] for f in findings_of(doc, g["id"]))
            w(f"- **{g['title']}** ({ids}): {g['fix']}")
        w("")
    w("---")
    w("")
    _scope_short(w, t, doc)
    return "\n".join(out)


def render_dev_doc(doc: dict) -> str:
    t = _labels(doc)
    lang = doc.get("lang", "vi")
    cn = cat.CONFIDENCE_NAMES[lang]
    sc = doc.get("scope") or {}
    gtitle = {g["id"]: g["title"] for g in doc.get("groups") or []}
    findings = sorted(doc.get("findings") or [], key=lambda f: (cat.SEV_ORDER.get(f["severity"], 9), f["group"]))
    out: list[str] = []
    w = out.append
    w(f"# {t['title_b']}: {doc.get('app', '')}")
    w("")
    w(f"*{t['sub_b']}*")
    w("")
    w(f"- **{t['date']}:** {sc.get('checked_on', '')}")
    w(f"- **{t['method']}:** {cat.POSITIONING[lang]}")
    w("")
    w(t["counting"].format(x=len(findings), y=len(doc.get("groups") or [])))
    w("")
    _scope(w, t, doc)
    _tally_tables(w, t, doc)
    w(f"## {t['summary']}")
    w("")
    w(f"| {t['ids']} | {t['sev']} | {t['conf']} | {t['rule']} | {t['where']} | {t['effort']} | {t['group']} |")
    w("|---|---|---|---|---|---|---|")
    for f in findings:
        w(f"| {f['id']} | {t['sev_names'][f['severity']]} | {cn[f['confidence']]} | `{f['rule']}` | "
          f"`{f['location']}` | {f['effort']} | {gtitle.get(f['group'], f['group'])} |")
    w("")
    if doc.get("rejected"):
        w(f"## {t['rejected']}")
        w("")
        w(f"| {t['ids']} | {t['rule']} | {t['where']} | {t['reason']} |")
        w("|---|---|---|---|")
        for r in doc["rejected"]:
            w(f"| {r['id']} | `{r['rule']}` | `{r['location']}` | {r['reason']} |")
        w("")
    noted = [g for g in doc.get("groups") or [] if g.get("confidence_note") or g.get("severity_note")]
    if noted:
        w(f"## {t['group_notes']}")
        w("")
        for g in noted:
            w(f"- **{g['title']}**")
            if g.get("confidence_note"):
                w(f"  - {t['why_conf']}: {g['confidence_note']}")
            if g.get("severity_note"):
                w(f"  - {t['why_sev']}: {g['severity_note']}")
        w("")
    w(f"## {t['details']}")
    w("")
    for f in findings:
        w(f"### {f['id']} · {t['sev_names'][f['severity']]} · {cn[f['confidence']]} · {f['rule']}")
        w(f"- **{t['where']}:** `{f['location']}`")
        w(f"- **{t['group']}:** {gtitle.get(f['group'], f['group'])}")
        w(f"- **{t['evidence']}:** {f['evidence']}")
        w(f"- **{t['basis']}:** {f['basis']}")
        if f.get("confidence_note"):
            w(f"- **{t['why_conf']}:** {f['confidence_note']}")
        w(f"- **{t['effort']}:** {f['effort']}")
        w(f"- **{t['fix']}:** {f['fix']}")
        w(f"- **{t['accept']}:** {f['acceptance']}")
        w("")
    return "\n".join(out)


# ----------------------------------------------------------------------------- verify

_SECRET_RES = [
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),          # JWT
    re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}"),                                    # Stripe
    re.compile(r"\bsk-(ant|proj|or-v1)-[A-Za-z0-9_-]{16,}"),                                 # Anthropic / OpenAI / OpenRouter
    re.compile(r"\b(ghp|gho|ghs)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"),          # GitHub
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                                      # AWS
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),                             # SendGrid
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),                                            # Slack
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[a-z]+_[0-9a-f]{24,}\b"),                                                  # prefix_<long hex> literals
]
_ID_RE = re.compile(r"\bTT-[0-9a-f]{6}\b")


def verify(doc: dict, report_a: str, report_b: str, strict: bool = True) -> list[str]:
    """Return a list of problems; empty means PASS."""
    problems: list[str] = []
    t = _labels(doc)
    findings = doc.get("findings") or []
    groups = doc.get("groups") or []
    rejected = doc.get("rejected") or []
    if doc.get("schema") != SCHEMA:
        problems.append(f"schema is {doc.get('schema')!r}, expected {SCHEMA}")

    ids = [f.get("id") for f in findings]
    for i, n in Counter(ids).items():
        if n > 1:
            problems.append(f"duplicate finding id in data: {i}")
    rej_ids = {r.get("id") for r in rejected}
    for i in rej_ids & set(ids):
        problems.append(f"id is both a finding and rejected: {i}")
    known = set(ids) | rej_ids
    for name, text, allowed in (("A", report_a, set(ids)), ("B", report_b, known)):
        seen = set(_ID_RE.findall(text))
        for i in sorted(set(ids) - seen):
            problems.append(f"report {name} is missing finding {i}")
        for i in sorted(seen - allowed):
            problems.append(f"report {name} mentions {i}, which is not a {'finding' if name == 'A' else 'finding or rejected item'} in the data")
    for f in findings:
        heads = len(re.findall(rf"^### {re.escape(f['id'])} ", report_b, re.M))
        if heads != 1:
            problems.append(f"report B has {heads} detail sections for {f['id']} (expected 1)")

    gids = [g.get("id") for g in groups]
    for i, n in Counter(gids).items():
        if n > 1:
            problems.append(f"duplicate group id: {i}")
    for f in findings:
        if f.get("group") not in gids:
            problems.append(f"{f['id']} points to unknown group {f.get('group')!r}")
    for g in groups:
        members = findings_of(doc, g["id"])
        if not members:
            problems.append(f"group {g['id']} has no findings")
            continue
        worst = _worst([m["severity"] for m in members])
        if g.get("severity") != worst:
            problems.append(f"group {g['id']} severity {g.get('severity')} != worst of its findings ({worst})")
        confs = {m["confidence"] for m in members}
        if confs != {g.get("confidence")}:
            problems.append(f"group {g['id']} confidence {g.get('confidence')} != its findings {sorted(confs)}")
        sevs = {m["severity"] for m in members}
        if strict and len(sevs) > 1 and not g.get("severity_note"):
            problems.append(f"group {g['id']} mixes severities {sorted(sevs)} without a severity_note")

    for f in findings:
        for key in ("severity", "confidence", "rule", "location", "evidence", "basis", "fix", "acceptance", "effort"):
            if not str(f.get(key, "")).strip():
                problems.append(f"{f.get('id')} has no {key}")
        if f.get("severity") not in SEVERITIES:
            problems.append(f"{f.get('id')} has invalid severity {f.get('severity')!r}")
        if f.get("confidence") not in cat.CONFIDENCE_LEVELS:
            problems.append(f"{f.get('id')} has invalid confidence {f.get('confidence')!r}")
        if f.get("acceptance") and f["acceptance"].strip()[:60] not in report_b:
            problems.append(f"report B does not show the acceptance criteria of {f['id']}")

    # Tallies printed in A and B must match the data.
    counted = counted_groups(doc)
    exp_sev = Counter(g["severity"] for g in counted)
    exp_conf = Counter(g["confidence"] for g in counted)
    cn = cat.CONFIDENCE_NAMES[doc.get("lang", "vi")]
    for name, text in (("A", report_a), ("B", report_b)):
        for s in SEVERITIES:
            m = re.search(rf"^\| {re.escape(SEV_ICON[s])} {re.escape(t['sev_names'][s])} \| (\d+) \|$", text, re.M)
            if not m:
                problems.append(f"report {name} has no severity tally row for {s}")
            elif int(m.group(1)) != exp_sev.get(s, 0):
                problems.append(f"report {name} says {m.group(1)} {s} issues, data has {exp_sev.get(s, 0)}")
        for c in ("evident", "config", "owner"):
            m = re.search(rf"^\| {re.escape(cn[c])} \| (\d+) \|$", text, re.M)
            if not m:
                problems.append(f"report {name} has no confidence tally row for {c}")
            elif int(m.group(1)) != exp_conf.get(c, 0):
                problems.append(f"report {name} says {m.group(1)} '{c}' issues, data has {exp_conf.get(c, 0)}")
        counting = t["counting"].format(x=len(findings), y=len(groups))
        if counting not in text:
            problems.append(f"report {name} does not state the count line ({len(findings)} items, {len(groups)} groups)")
    cfg = [g for g in counted if g["confidence"] == "config"]
    if cfg:
        line = t["v_config"].format(n=len(cfg), m=sum(g["severity"] == "CRITICAL" for g in cfg))
        if line not in report_a:
            problems.append("report A does not state the configuration-dependent count that matches the data")

    for name, text in (("A", report_a), ("B", report_b)):
        for marker in INTERNAL_MARKERS:
            if marker.lower() in text.lower():
                problems.append(f"report {name} contains internal marker {marker!r}")
        for rx in _SECRET_RES:
            m = rx.search(text)
            if m:
                problems.append(f"report {name} contains an unmasked secret-like value ({m.group(0)[:8]}…)")
    sc = doc.get("scope") or {}
    skipped = sum(int(x.get("count") or 0) for x in sc.get("files_skipped") or [])
    if isinstance(sc.get("files_in_scope"), int) and isinstance(sc.get("files_processed"), int) \
            and sc["files_processed"] + skipped != sc["files_in_scope"]:
        problems.append(f"scope: processed {sc['files_processed']} + skipped {skipped} != in scope {sc['files_in_scope']}")
    for key in ("commit", "thanhtra_version", "steps"):
        if not sc.get(key):
            problems.append(f"scope has no {key}")
    words_a = len(report_a.split())
    if strict and words_a > OWNER_WORD_BUDGET:
        problems.append(f"report A has {words_a} words; the owner report should stay under {OWNER_WORD_BUDGET} "
                        "(about 4 pages): shorten consequences and fixes in the data, details belong in report B")
    if "```" in report_a:
        problems.append("report A contains a code block (owner report must not paste code)")
    return problems
