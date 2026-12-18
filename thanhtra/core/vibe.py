"""Wave-1 `vibe-app` profile: deterministic checks that produce the CERTAIN tier.

Two tiers:

- **certain** — a check found definite evidence (a migration that creates a
  table without enabling RLS, a service_role JWT in client code, a hook that
  runs a file shipped inside the repo …). These go in the main report and are
  counted. Target: under 30 on a real repo.
- **suspect** — keyword hotspots from `prescan.HOTSPOT_PATTERNS`. They go to an
  appendix and are never counted as findings.

Each checker is `fn(root, files, ctx) -> list[finding]` and is registered for one
rule ID. A checker runs only if stack selection (`stack.select_rules`) says its
rule applies. Findings never carry raw secret values — use `mask()`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

Finding = dict
Checker = Callable[[Path, list[str], dict], list[Finding]]

CHECKERS: dict[str, list[Checker]] = {}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Paths that are never app code: docs, tests, fixtures, examples, scratch.
NON_APP_RE = re.compile(
    r"(^|/)(docs?|documentation|Archive|archive|examples?|samples?|scratch|"
    r"tests?|__tests__|__mocks__|fixtures?|e2e|spec|cypress|playwright|"
    r"storybook|\.storybook)(/|$)"
    r"|\.(test|spec|stories)\.[cm]?[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.(py|go)$"
)


def is_app_path(rel: str) -> bool:
    return not NON_APP_RE.search(rel)


def register(rule_id: str) -> Callable[[Checker], Checker]:
    def deco(fn: Checker) -> Checker:
        CHECKERS.setdefault(rule_id, []).append(fn)
        return fn
    return deco


def finding(rule_id: str, severity: str, path: str, line: int, title: str,
            evidence: str, fix: str, source: str = "thanhtra") -> Finding:
    return {
        "rule_id": rule_id,
        "tier": "certain",
        "severity": severity,
        "path": path,
        "line": line,
        "title": title,
        "evidence": evidence[:300],
        "fix": fix,
        "source": source,
    }


def read_text(path: Path, limit: int = 2_000_000) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def run_checks(root: Path, files: list[str], rule_selection: list[dict],
               ctx: dict | None = None) -> list[Finding]:
    """Run every registered checker whose rule the stack selected."""
    # Import checker modules for their @register side effects.
    from thanhtra.core import vibe_rules  # noqa: F401

    ctx = dict(ctx or {})
    run_ids = {r["rule_id"] for r in rule_selection if r.get("run")}
    out: list[Finding] = []
    seen: set[tuple] = set()
    for rule_id, checkers in CHECKERS.items():
        if rule_id not in run_ids:
            continue
        for fn in checkers:
            for f in fn(root, files, ctx):
                key = (f["rule_id"], f["path"], f["line"])
                if key in seen:
                    continue
                seen.add(key)
                out.append(f)
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule_id"], f["path"], f["line"]))
    return out


def split_tiers(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    certain = [f for f in findings if f.get("tier") == "certain"]
    suspect = [f for f in findings if f.get("tier") != "certain"]
    return certain, suspect


def tier_summary(certain: list[Finding], hotspots_by_rule: dict,
                 suspect_findings: list[Finding] | None = None) -> dict:
    by_rule: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for f in certain:
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    suspect = {k: len(v) for k, v in (hotspots_by_rule or {}).items() if v}
    for f in suspect_findings or []:
        suspect[f["rule_id"]] = suspect.get(f["rule_id"], 0) + 1
    return {
        "certain_count": len(certain),
        "certain_by_rule": dict(sorted(by_rule.items())),
        "certain_by_severity": by_sev,
        "certain_target_met": len(certain) < 30,
        "suspect_count": sum(suspect.values()),
        "suspect_by_rule": dict(sorted(suspect.items())),
    }
