"""gitleaks / osv-scanner adapters: parsing, tiering, privacy, missing-tool gaps.

The real binaries are not required: `_run` and `shutil.which` are patched so the
suite stays stdlib-only and offline.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from thanhtra.core import external


def fake_gitleaks(items):
    def _run(cmd, cwd, timeout):
        report = Path(cmd[cmd.index("--report-path") + 1])
        report.write_text(json.dumps(items), encoding="utf-8")
        return 0, "", ""
    return _run


def leak(rule, path, line=3, **extra):
    item = {"RuleID": rule, "Description": f"{rule} found", "File": path, "StartLine": line,
            "Commit": "abcdef1234567890", "Date": "2026-02-16T08:00:00Z",
            "Author": "Someone", "Email": "someone@example.invalid",
            "Match": "REDACTED", "Secret": "REDACTED"}
    item.update(extra)
    return item


class GitleaksTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "src").mkdir()
        (self.root / "src" / "config.ts").write_text("x\n" * 10, encoding="utf-8")
        (self.root / "docs").mkdir()
        (self.root / "docs" / "notes.md").write_text("x\n" * 10, encoding="utf-8")

    def run_with(self, items):
        with mock.patch.object(external.shutil, "which", return_value="/bin/gitleaks"), \
                mock.patch.object(external, "_run", side_effect=fake_gitleaks(items)):
            return external.run_gitleaks(self.root, is_git=True)

    def test_specific_key_in_app_file_is_certain_critical(self):
        found, gaps = self.run_with([leak("aws-access-token", "src/config.ts")])
        self.assertEqual(gaps, [])
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f["rule_id"], f["tier"], f["severity"], f["source"]),
                         ("HARDCODED-SECRET", "certain", "CRITICAL", "gitleaks"))

    def test_history_only_specific_key_stays_certain_high(self):
        found, _ = self.run_with([leak("private-key", "old/service-account.txt", 10)])
        self.assertEqual((found[0]["tier"], found[0]["severity"]), ("certain", "HIGH"))
        self.assertIn("git history only", found[0]["title"])

    def test_generic_heuristic_and_docs_are_suspect(self):
        found, _ = self.run_with([
            leak("generic-api-key", "src/config.ts"),
            leak("aws-access-token", "docs/notes.md"),
        ])
        self.assertEqual({f["tier"] for f in found}, {"suspect"})

    def test_author_email_and_value_never_copied(self):
        found, _ = self.run_with([leak("aws-access-token", "src/config.ts")])
        blob = json.dumps(found)
        self.assertNotIn("example.invalid", blob)
        self.assertNotIn("Someone", blob)

    def test_duplicates_across_commits_collapse(self):
        found, _ = self.run_with([leak("private-key", "a.txt", 1, Commit="1" * 40),
                                  leak("private-key", "a.txt", 1, Commit="2" * 40)])
        self.assertEqual(len(found), 1)

    def test_missing_tool_is_a_gap_not_an_error(self):
        with mock.patch.object(external.shutil, "which", return_value=None):
            found, gaps = external.run_gitleaks(self.root, is_git=True)
        self.assertEqual(found, [])
        self.assertIn("gitleaks not installed", gaps[0])


OSV_OUTPUT = {
    "results": [{
        "source": {"path": "/repo/pnpm-lock.yaml", "type": "lockfile"},
        "packages": [{
            "package": {"name": "next", "version": "15.0.0", "ecosystem": "npm"},
            "vulnerabilities": [{
                "id": "GHSA-aaaa-bbbb-cccc",
                "affected": [{"package": {"name": "next"},
                              "ranges": [{"events": [{"introduced": "0"}, {"fixed": "15.2.3"}]}]}],
            }],
            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"],
                        "aliases": ["CVE-2025-29927", "GHSA-aaaa-bbbb-cccc"],
                        "max_severity": "9.1"}],
        }],
    }],
}


class OsvTest(unittest.TestCase):
    def test_parses_groups_into_dependency_vulnerabilities(self):
        with mock.patch.object(external.shutil, "which", return_value="/bin/osv-scanner"), \
                mock.patch.object(external, "_run", return_value=(1, json.dumps(OSV_OUTPUT), "")):
            vulns, gaps, ran = external.run_osv(Path("/repo"))
        self.assertTrue(ran)
        self.assertEqual(gaps, [])
        self.assertEqual(len(vulns), 1)
        v = vulns[0]
        self.assertEqual((v["package"], v["severity"], v["advisory"], v["fix_versions"], v["lockfile"]),
                         ("next", "CRITICAL", "CVE-2025-29927", ["15.2.3"], "pnpm-lock.yaml"))

    def test_no_lockfile_is_clean_run(self):
        with mock.patch.object(external.shutil, "which", return_value="/bin/osv-scanner"), \
                mock.patch.object(external, "_run", return_value=(128, "", "No package sources found")):
            vulns, gaps, ran = external.run_osv(Path("/repo"))
        self.assertEqual((vulns, gaps, ran), ([], [], True))

    def test_missing_tool_falls_back(self):
        with mock.patch.object(external.shutil, "which", return_value=None):
            vulns, gaps, ran = external.run_osv(Path("/repo"))
        self.assertFalse(ran)
        self.assertIn("osv-scanner not installed", gaps[0])

    def test_cvss_bands(self):
        self.assertEqual([external._cvss_label(x) for x in ("9.8", "7.5", "5", "2", None)],
                         ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])


if __name__ == "__main__":
    unittest.main()
