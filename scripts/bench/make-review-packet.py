#!/usr/bin/env python3
"""Build a reviewer packet (one markdown file per app) for a review pass.

usage: make-review-packet.py <app-name> <machine-result.json> <agent-report.md> <out.md>

Merges the Certain tier of the CLI with the findings the agent skill listed in the
fenced json block at the end of its report (same file + rule are merged), then adds
the Suspect appendix. The reviewer (a person or an AI model) marks each item giu / bo, and may add items.
Never reads answer keys.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def agent_findings(report: str) -> list[dict]:
    blocks = re.findall(r"```json\s*\n(.*?)```", report, re.S)
    for block in reversed(blocks):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            data = data.get("findings", [])
        if isinstance(data, list):
            return [f for f in data if isinstance(f, dict)]
    return []


def cell(text: object) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def main() -> int:
    app, machine_path, agent_path, out_path = sys.argv[1:5]
    evidence = json.loads(Path(machine_path).read_text())["evidence"]
    report = Path(agent_path).read_text()

    rows: list[dict] = []
    index: dict[tuple[str, str], dict] = {}
    for f in evidence.get("certain_findings", []):
        row = {"rule": f["rule_id"], "severity": f.get("severity", ""), "file": f["path"], "line": f.get("line"),
               "title": f["title"], "source": "máy"}
        rows.append(row)
        index[(row["file"], row["rule"])] = row
    for f in agent_findings(report):
        key = (str(f.get("file", "")), str(f.get("rule", "")))
        if key in index:
            index[key]["source"] = "máy + agent"
            continue
        row = {"rule": f.get("rule", ""), "severity": f.get("severity", ""), "file": f.get("file", ""),
               "line": f.get("line"), "title": f.get("title", ""), "source": "agent"}
        rows.append(row)
        index[key] = row

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    rows.sort(key=lambda r: (order.get(str(r["severity"]).upper(), 9), r["file"]))

    lines = [
        f"# Phiếu duyệt: {app}",
        "",
        f"Mã nguồn để mở xem: `ban-sao-duyet/{app}/`. Báo cáo đầy đủ của agent: `agent/agent-{app}.md`.",
        "",
        "Giờ bắt đầu: ____  Giờ xong: ____  Số phút thật: ____",
        "",
        "## A. Danh sách phát hiện: ghi `giữ` hoặc `bỏ` vào cột Quyết định",
        "",
        "| # | Mức | Luật | File:dòng | Phát hiện | Nguồn | Quyết định | Ghi chú |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(rows, 1):
        loc = f"{r['file']}:{r['line']}" if r["line"] else r["file"]
        lines.append(f"| {i} | {cell(r['severity'])} | {cell(r['rule'])} | `{cell(loc)}` | {cell(r['title'])} | "
                     f"{r['source']} |  |  |")
    lines += [
        "",
        "## B. Phụ lục Đáng nghi: chỉ ghi `thêm` nếu đọc code thấy đúng là lỗi (bỏ trống = không đưa vào)",
        "",
        "| # | Luật | File:dòng | Gợi ý của máy | Quyết định |",
        "|---|---|---|---|---|",
    ]
    for i, f in enumerate(evidence.get("suspect_findings", []), 1):
        loc = f"{f['path']}:{f.get('line')}" if f.get("line") else f["path"]
        lines.append(f"| S{i} | {cell(f['rule_id'])} | `{cell(loc)}` | {cell(f['title'])} |  |")
    lines += [
        "",
        "## C. Lỗi tự thấy thêm khi duyệt (nếu có)",
        "",
        "| File:dòng | Mô tả ngắn |",
        "|---|---|",
        "|  |  |",
        "",
    ]
    Path(out_path).write_text("\n".join(lines), encoding="utf-8")
    print(f"{app}: {len(rows)} findings ({sum(r['source'] != 'máy' for r in rows)} from agent), "
          f"{len(evidence.get('suspect_findings', []))} suspect")
    return 0


if __name__ == "__main__":
    sys.exit(main())
