"""Borrowed scanners: gitleaks (secrets) and osv-scanner (dependency CVEs).

Thanh Tra does not re-implement what mature tools already do well. It calls
them when installed, normalizes their JSON, and merges the result into the
same two-tier report. A missing tool becomes a gap note, never an error.

Privacy: gitleaks runs with --redact, and only rule/file/line/commit/date are
kept. Author name, e-mail, repo URL and the matched text are dropped.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from thanhtra.core.vibe import finding, is_app_path

# gitleaks rule IDs that are pure heuristics (entropy + a name like *_KEY):
# storage keys, cache keys, i18n keys. Never CERTAIN on their own.
GITLEAKS_HEURISTIC_RULES = {"generic-api-key", "curl-auth-header", "jwt", "jwt-base64"}


def _run(cmd: list[str], cwd: Path, timeout: int) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def tool_versions() -> dict[str, str | None]:
    """Versions of the borrowed tools, for the report's method section."""
    out: dict[str, str | None] = {}
    for name, args in (("gitleaks", ["version"]), ("osv-scanner", ["--version"]), ("semgrep", ["--version"])):
        exe = shutil.which(name)
        if not exe:
            out[name] = None
            continue
        rc, stdout, _ = _run([exe, *args], Path.cwd(), 20)
        m = re.search(r"\d+\.\d+\.\d+", stdout or "")
        out[name] = m.group(0) if rc == 0 and m else "unknown"
    return out


def run_gitleaks(root: Path, is_git: bool, timeout: int = 300) -> tuple[list[dict], list[str]]:
    """Return (findings, gaps). Findings carry tier certain/suspect."""
    exe = shutil.which("gitleaks")
    if not exe:
        return [], ["gitleaks not installed: secret scan fell back to Thanh Tra's built-in patterns "
                    "(suspect tier only). Install: brew install gitleaks"]
    with tempfile.TemporaryDirectory(prefix="thanhtra-gitleaks-") as tmp:
        report = Path(tmp) / "gitleaks.json"
        sub = "git" if is_git else "dir"
        rc, _out, err = _run(
            [exe, sub, str(root), "--report-format", "json", "--report-path", str(report),
             "--redact", "--exit-code", "0", "--no-banner", "--log-level", "error"],
            root, timeout,
        )
        if rc != 0 or not report.exists():
            return [], [f"gitleaks failed (rc={rc}): {(err or '').strip()[:200]}"]
        try:
            raw = json.loads(report.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError:
            return [], ["gitleaks produced unreadable JSON"]
    out: list[dict] = []
    seen: set[tuple] = set()
    for item in raw if isinstance(raw, list) else []:
        rel = str(item.get("File", ""))
        rule = str(item.get("RuleID", "secret"))
        line = int(item.get("StartLine") or 1)
        key = (rel, line, rule)
        if key in seen:
            continue
        seen.add(key)
        in_tree = (root / rel).is_file()
        commit = str(item.get("Commit") or "")[:10]
        date = str(item.get("Date") or "")[:10]
        where = "current files" if in_tree else f"git history only (commit {commit}, {date})"
        heuristic = rule in GITLEAKS_HEURISTIC_RULES
        f = finding(
            "HARDCODED-SECRET", "CRITICAL" if in_tree else "HIGH", rel, line,
            f"{item.get('Description') or 'Secret detected'} ({rule}, {where})",
            f"gitleaks rule {rule}; value redacted",
            "Rotate the credential first (assume it is compromised), then move it to a secret store / server env. "
            + ("" if in_tree else "Removing it from history does not un-leak it; rotation is what matters."),
            source="gitleaks",
        )
        # A specific-format key (AWS, private key, provider token) stays CERTAIN even
        # when it only lives in git history: once pushed it must be rotated.
        if heuristic or not is_app_path(rel):
            f["tier"] = "suspect"
            if heuristic:
                f["severity"] = "MEDIUM"
        out.append(f)
    return out, []


def _cvss_label(score: str | float | None) -> str:
    try:
        s = float(score)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    return "LOW"


def run_osv(root: Path, timeout: int = 300) -> tuple[list[dict], list[str], bool]:
    """Return (vulnerabilities, gaps, ran). `ran` False → caller falls back to npm/pip audit."""
    exe = shutil.which("osv-scanner")
    if not exe:
        return [], ["osv-scanner not installed: fell back to npm/pnpm/pip/cargo audit. "
                    "Install: brew install osv-scanner"], False
    rc, out, err = _run([exe, "scan", "source", "-r", "--format", "json", str(root)], root, timeout)
    # rc 0 = clean, 1 = vulnerabilities found, 128 = no lockfile found
    if rc == 128 or "no package sources found" in (err or "").lower():
        return [], [], True
    if rc not in (0, 1):
        return [], [f"osv-scanner failed (rc={rc}): {(err or '').strip().splitlines()[-1:] }"], False
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        return [], ["osv-scanner produced unreadable JSON"], False
    vulns: list[dict] = []
    for res in data.get("results") or []:
        source = str((res.get("source") or {}).get("path", ""))
        try:
            source = str(Path(source).resolve().relative_to(root.resolve()))
        except ValueError:
            pass
        for pkg in res.get("packages") or []:
            info = pkg.get("package") or {}
            by_id = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for group in pkg.get("groups") or []:
                ids = group.get("ids") or []
                fixed: set[str] = set()
                for vid in ids:
                    for aff in (by_id.get(vid) or {}).get("affected") or []:
                        if (aff.get("package") or {}).get("name") != info.get("name"):
                            continue
                        for rng in aff.get("ranges") or []:
                            for ev in rng.get("events") or []:
                                if ev.get("fixed"):
                                    fixed.add(ev["fixed"])
                aliases = [a for a in group.get("aliases") or [] if a not in ids]
                cve = next((a for a in group.get("aliases") or [] if a.startswith("CVE-")), None)
                vulns.append({
                    "package": info.get("name"),
                    "version": info.get("version"),
                    "ecosystem": info.get("ecosystem"),
                    "severity": _cvss_label(group.get("max_severity")),
                    "cvss": group.get("max_severity") or None,
                    "advisory": cve or (ids[0] if ids else ""),
                    "ids": ids,
                    "aliases": aliases,
                    "fix_versions": sorted(fixed),
                    "lockfile": source,
                    "source": "osv-scanner",
                })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    vulns.sort(key=lambda v: (order.get(v["severity"], 9), str(v["package"])))
    return vulns, [], True
