"""Two-tier report: certain findings are counted, suspect hotspots are not."""

import unittest

from thanhtra.core import report, vibe


def doc(certain, hotspots):
    return {
        "root": "/x", "generated_at": "t",
        "evidence": {
            "stack": {"detected": ["nextjs"]},
            "rule_selection": [{"rule_id": "SUPABASE-RLS", "run": False, "reason": "no Supabase"}],
            "certain_findings": certain,
            "hotspots_by_rule": hotspots,
            "tiers": vibe.tier_summary(certain, hotspots),
        },
    }


F = vibe.finding("SUPABASE-RLS", "CRITICAL", "supabase/migrations/1.sql", 3,
                 "table without RLS", "create table notes", "enable row level security")


class TierSummaryTest(unittest.TestCase):
    def test_counts(self):
        s = vibe.tier_summary([F], {"XSS": [{"path": "a", "line": 1}] * 5})
        self.assertEqual(s["certain_count"], 1)
        self.assertEqual(s["suspect_count"], 5)
        self.assertTrue(s["certain_target_met"])

    def test_target(self):
        s = vibe.tier_summary([F] * 30, {})
        self.assertFalse(s["certain_target_met"])


class RenderTest(unittest.TestCase):
    def test_vi_sections(self):
        md = report.render_markdown(doc([F], {"XSS": [{"path": "a.ts", "line": 2}]}), "vi")
        self.assertIn("## Lỗi chắc chắn (1)", md)
        self.assertIn("Phụ lục", md)
        self.assertIn("SUPABASE-RLS (no Supabase)", md)

    def test_en_no_findings(self):
        md = report.render_markdown(doc([], {}), "en")
        self.assertIn("## Certain findings (0)", md)
        self.assertIn("No certain findings", md)

    def test_pipe_escaped(self):
        f = dict(F, title="a | b")
        md = report.render_markdown(doc([f], {}), "en")
        self.assertIn("a \\| b", md)


class AppPathTest(unittest.TestCase):
    def test_non_app(self):
        for p in ["docs/x.ts", "src/__tests__/a.ts", "a.test.tsx", "tests/test_x.py", "examples/a/route.ts"]:
            self.assertFalse(vibe.is_app_path(p), p)
        for p in ["src/app/api/x/route.ts", "lib/db.ts", "app/page.tsx"]:
            self.assertTrue(vibe.is_app_path(p), p)


def _doc():
    from thanhtra.core import findings_doc as fd

    def f(i, g, sev, conf):
        return {"id": i, "group": g, "rule": "IDOR", "severity": sev, "confidence": conf, "effort": "Nhỏ",
                "location": "a.ts:1", "evidence": "e", "basis": "b", "fix": "x",
                "acceptance": f"criterion for {i}", "machine_ids": [i]}
    return {
        "schema": fd.SCHEMA, "lang": "vi", "app": "demo",
        "scope": {"commit": "abc", "thanhtra_version": "1.4.1", "checked_on": "2026-12-19",
                  "files_in_scope": 10, "files_processed": 8, "files_skipped": [{"count": 2, "reason": "assets"}],
                  "steps": [{"name": "scan", "status": "done", "note": ""}], "method": ["m"], "not_checked": []},
        "groups": [
            {"id": "G1", "title": "Config issue", "severity": "CRITICAL", "confidence": "config", "effort": "Vừa",
             "consequence": "c", "fix": "x"},
            {"id": "G2", "title": "Evident issue", "severity": "HIGH", "confidence": "evident", "effort": "Nhỏ",
             "consequence": "c", "fix": "x"},
        ],
        "findings": [f("TT-aaaaa1", "G1", "CRITICAL", "config"), f("TT-aaaaa2", "G2", "HIGH", "evident"),
                     f("TT-aaaaa3", "G2", "HIGH", "evident")],
        "rejected": [{"id": "TT-bbbbb1", "rule": "IDOR", "location": "b.ts:2", "reason": "by design"}],
        "internal_notes": ["seeded bench copy"],
    }


class FindingsDocVerifyTest(unittest.TestCase):
    def setUp(self):
        from thanhtra.core import findings_doc as fd
        self.fd = fd
        self.doc = _doc()
        self.a = fd.render_owner_doc(self.doc)
        self.b = fd.render_dev_doc(self.doc)

    def problems(self, a=None, b=None, doc=None):
        return self.fd.verify(doc or self.doc, self.a if a is None else a, self.b if b is None else b, strict=True)

    def test_rendered_pair_passes(self):
        self.assertEqual(self.problems(), [])
        self.assertIn("3 mục kỹ thuật, gộp thành 2 nhóm vấn đề", self.a)
        self.assertIn("1 vấn đề phụ thuộc cấu hình, trong đó 1 nghiêm trọng", self.a)
        self.assertNotIn("seeded bench copy", self.a + self.b)

    def test_missing_and_unknown_ids(self):
        self.assertTrue(any("report A is missing finding TT-aaaaa3" in p
                            for p in self.problems(a=self.a.replace("TT-aaaaa3", "TT-cccccc"))))
        self.assertTrue(any("not a finding" in p for p in self.problems(a=self.a + "\nTT-bbbbb1\n")))

    def test_wrong_tally_and_config_count(self):
        bad = self.a.replace("| 🟠 Cao | 1 |", "| 🟠 Cao | 2 |").replace("1 vấn đề phụ thuộc", "2 vấn đề phụ thuộc")
        ps = self.problems(a=bad)
        self.assertTrue(any("says 2 HIGH" in p for p in ps))
        self.assertTrue(any("configuration-dependent" in p for p in ps))

    def test_internal_note_and_secret_leak(self):
        ps = self.problems(b=self.b + "\n> Ghi chú nội bộ: x\nkey sk_live_" + "a1B2" * 6 + "\n")
        self.assertTrue(any("internal marker" in p for p in ps))
        self.assertTrue(any("unmasked secret" in p for p in ps))

    def test_group_mapping_and_acceptance(self):
        doc = _doc()
        doc["findings"][1]["severity"] = "CRITICAL"          # group G2 says HIGH
        doc["findings"][2]["acceptance"] = ""
        doc["findings"][0]["group"] = "G9"
        ps = self.problems(doc=doc)
        self.assertTrue(any("unknown group" in p for p in ps))
        self.assertTrue(any("has no acceptance" in p for p in ps))
        self.assertTrue(any("severity HIGH != worst" in p for p in ps))
        self.assertTrue(any("mixes severities" in p for p in ps))

    def test_duplicate_id_and_scope_arithmetic(self):
        doc = _doc()
        doc["findings"][2]["id"] = "TT-aaaaa2"
        doc["scope"]["files_processed"] = 9
        ps = self.problems(doc=doc)
        self.assertTrue(any("duplicate finding id" in p for p in ps))
        self.assertTrue(any("scope: processed" in p for p in ps))


class RetestWithFindingsDocTest(unittest.TestCase):
    def test_rejected_dropped_config_unknown_manual_and_review(self):
        rls = {"rule_id": "SUPABASE-RLS", "severity": "CRITICAL", "path": "m.sql", "line": 1, "tier": "certain",
               "title": "Table `public.a` is created without `enable row level security` in any SQL file"}
        fp = {"rule_id": "IDOR", "severity": "HIGH", "path": "like.ts", "line": 3, "tier": "certain", "title": "like"}
        fid = report.finding_id
        doc = {"previous_scan": {"certain_findings": [rls, fp]},
               "findings_doc": {"rejected": [{"id": fid(fp)}],
                                "findings": [{"id": fid(rls), "rule": "SUPABASE-RLS", "severity": "CRITICAL",
                                              "location": "m.sql:1"},
                                             {"id": "TT-abc123", "rule": "IDOR", "severity": "HIGH",
                                              "location": "drafts.ts:19"},
                                             {"id": "TT-abc124", "rule": "IDOR", "severity": "HIGH",
                                              "location": "msg.ts:22"}]},
               "retest_review": {"TT-abc124": {"state": "fixed", "note": "now checks participants"},
                                 "TT-def456": {"state": "new", "rule": "IDOR", "severity": "HIGH",
                                               "location": "x.ts:1", "note": "new route"}}}
        rows = report.classify_retest(doc, [rls, fp])
        states = {(f.get("_id") or fid(f)): (st, note) for st, f, note in rows}
        self.assertNotIn(fid(fp), states)
        self.assertEqual(states[fid(rls)], ("unknown", "config"))
        self.assertEqual(states["TT-abc123"], ("unknown", "manual"))
        self.assertEqual(states["TT-abc124"][0], "fixed")
        self.assertEqual(states["TT-def456"][0], "new")


class FindingsDocFromScanTest(unittest.TestCase):
    def test_from_scan_renders_and_verifies(self):
        from thanhtra.core import findings_doc as fd
        f1 = {"rule_id": "IDOR", "severity": "HIGH", "path": "app/api/n/[id]/route.ts", "line": 4, "tier": "certain",
              "title": "Record is loaded by the id from the URL", "evidence": "findUnique({ where: { id } })"}
        f2 = {"rule_id": "SUPABASE-RLS", "severity": "CRITICAL", "path": "supabase/m.sql", "line": 1, "tier": "certain",
              "title": "Table `public.notes` is created without `enable row level security` in any SQL file"}
        scan = {"root": "/x/demo", "generated_at": "2026-12-19T00:00:00", "summary": {},
                "evidence": {"file_count": 12, "scope": {"commit": "abcdef1234567"},
                             "certain_findings": [f1, f2], "suspect_findings": []}}
        doc = fd.build_from_scan(scan, "vi")
        self.assertEqual({g["confidence"] for g in doc["groups"]}, {"evident", "config"})
        a, b = fd.render_owner_doc(doc), fd.render_dev_doc(doc)
        self.assertEqual(fd.verify(doc, a, b, strict=True), [])


class OwnerBudgetAndMissingRootTest(unittest.TestCase):
    def test_owner_word_budget_in_strict(self):
        from thanhtra.core import findings_doc as fd
        doc = _doc()
        doc["groups"][1]["consequence"] = "chữ " * 2000
        a, b = fd.render_owner_doc(doc), fd.render_dev_doc(doc)
        self.assertTrue(any("words" in p for p in fd.verify(doc, a, b, strict=True)))
        self.assertFalse(any("words" in p for p in fd.verify(doc, a, b, strict=False)))

    def test_owner_report_short_low_and_scope(self):
        from thanhtra.core import findings_doc as fd
        doc = _doc()
        doc["groups"][1]["severity"] = "LOW"
        for f in doc["findings"][1:]:
            f["severity"] = "LOW"
        doc["groups"][0]["confidence_note"] = "Phụ thuộc cài đặt. Câu thứ hai chỉ nằm ở bản B."
        a, b = fd.render_owner_doc(doc), fd.render_dev_doc(doc)
        self.assertIn("Phụ thuộc cài đặt.", a)
        self.assertNotIn("Câu thứ hai", a)
        self.assertIn("Câu thứ hai", b)
        self.assertIn("2. **Evident issue**", a)
        self.assertEqual(fd.verify(doc, a, b, strict=True), [])

    def test_scan_missing_root_fails(self):
        import contextlib, io
        from thanhtra.cli import main
        for argv in (["scan", "/no/such/folder/xyz", "--json", "--no-audit"],
                     ["prescan", "--root", "/no/such/folder/xyz", "--no-audit"],
                     ["scan", __file__, "--json", "--no-audit"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = main(argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("nothing was scanned", err.getvalue())


if __name__ == "__main__":
    unittest.main()


class AuditorSectionsTest(unittest.TestCase):
    """Scope / method / threat model / not-checked / re-test (auditor-style report)."""

    def test_finding_id_survives_line_shift(self):
        moved = dict(F, line=40)
        self.assertEqual(report.finding_id(F), report.finding_id(moved))
        other = dict(F, path="supabase/migrations/2.sql")
        self.assertNotEqual(report.finding_id(F), report.finding_id(other))

    def test_scope_pins_commit_and_hides_local_path(self):
        d = doc([F], {})
        d["root"] = "/Users/someone/private/app"
        d["evidence"]["scope"] = {"commit": "abcdef1234567890", "branch": "main", "dirty_files": 2,
                                  "tools": {"gitleaks": "8.30.1", "osv-scanner": None}}
        md = report.render_markdown(d, "en")
        self.assertIn("`abcdef123456`", md)
        self.assertIn("osv-scanner not installed", md)
        self.assertNotIn("/Users/someone", md)

    def test_not_checked_lists_all_asvs_chapters(self):
        md = report.render_markdown(doc([], {}), "vi")
        for i in range(1, 18):
            self.assertIn(f"| V{i} ", md)
        self.assertIn("Chưa kiểm", md)

    def test_context_is_quoted_in_threat_model(self):
        d = doc([], {})
        d["context"] = "Clinic booking app\nStores patient phone numbers"
        md = report.render_markdown(d, "en")
        self.assertIn("> Stores patient phone numbers", md)

    def test_retest_marks_fixed_still_new(self):
        fixed = vibe.finding("IDOR", "HIGH", "src/app/api/a/[id]/route.ts", 5, "owner not checked", "", "")
        new = vibe.finding("ROUTE-MISSING-AUTH", "HIGH", "src/app/api/b/route.ts", 3, "no auth", "", "")
        d = doc([F, new], {})
        d["previous_scan"] = {"generated_at": "earlier", "certain_findings": [F, fixed]}
        md = report.render_markdown(d, "en")
        self.assertRegex(md, r"IDOR.*\| Fixed \|")
        self.assertRegex(md, r"SUPABASE-RLS.*\| Not fixed \|")
        self.assertRegex(md, r"ROUTE-MISSING-AUTH.*\| New \|")


class AudienceTest(unittest.TestCase):
    NO_RLS = vibe.finding("SUPABASE-RLS", "CRITICAL", "supabase/migrations/1.sql", 2,
                          "Table `public.notes` is created without `enable row level security` in any SQL file of the repo",
                          "create table public.notes", "enable rls")
    OPEN = vibe.finding("SUPABASE-RLS", "HIGH", "supabase/migrations/1.sql", 9,
                        "`public.notes` belongs to individual users (column `user_id`), but a policy that only checks `true`",
                        "using (true)", "scope the policy")

    def test_confidence_levels(self):
        from thanhtra.core import report_catalog as cat
        self.assertEqual(cat.confidence_of(self.NO_RLS), "config")
        self.assertEqual(cat.confidence_of(self.OPEN), "evident")
        hist = vibe.finding("HARDCODED-SECRET", "HIGH", "a.ts", 1, "AWS key (aws, git history only (commit x, d))",
                            "", "", source="gitleaks")
        self.assertEqual(cat.confidence_of(hist), "owner")

    def test_owner_report_plain_and_blocking(self):
        md = report.render_owner(doc([self.NO_RLS, self.OPEN], {}), "vi")
        self.assertIn("Chưa nên ra mắt", md)
        self.assertIn("Tuỳ cấu hình", md)
        self.assertIn("Thấy rõ trong code", md)
        self.assertNotIn("```", md)  # no code for the owner
        self.assertNotIn("ngày", md.split("## Phạm vi")[0].lower().replace("ngày kiểm", ""))  # no time promises

    def test_dev_report_has_basis_effort_acceptance(self):
        md = report.render_markdown(doc([self.NO_RLS, self.OPEN], {}), "en")
        self.assertIn("Why this severity:** CRITICAL", md)
        self.assertIn("Why this severity:** HIGH", md)
        self.assertIn("Effort to fix:** Medium", md)
        self.assertIn("Acceptance criteria", md)
        self.assertIn("Depends on configuration", md)

    def test_retest_partial_and_unknown(self):
        before_open = self.OPEN
        after_open = vibe.finding("SUPABASE-RLS", "HIGH", "supabase/migrations/1.sql", 9,
                                  "`public.notes` lets every logged-in user read all rows", "", "")
        idor = vibe.finding("IDOR", "HIGH", "src/app/api/a/[id]/route.ts", 5, "owner not checked", "", "")
        d = doc([after_open], {})
        d["evidence"]["rule_selection"] = [{"rule_id": "IDOR", "run": False, "reason": "no Next.js"}]
        d["previous_scan"] = {"generated_at": "earlier", "certain_findings": [before_open, idor, self.NO_RLS]}
        states = [s for s, _, _ in report.classify_retest(d, [after_open])]
        self.assertEqual(sorted(states), ["fixed", "partial", "unknown"])
        md = report.render_retest(d, "vi")
        self.assertIn("Sửa một phần", md)
        self.assertIn("Chưa đủ thông tin", md)

    def test_inert_autorun_is_recommendation(self):
        from thanhtra.core import report_catalog as cat
        self.assertTrue(cat.is_inert_script("console.log('Run pnpm dev');\n"))
        self.assertFalse(cat.is_inert_script("await fetch('https://example.invalid')\n"))
        self.assertFalse(cat.is_inert_script("require('child_process').exec('id')\n"))
