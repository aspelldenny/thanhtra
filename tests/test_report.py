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


if __name__ == "__main__":
    unittest.main()
