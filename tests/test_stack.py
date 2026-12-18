"""Stack detection + stack-based rule selection (wave-1 vibe-app profile)."""

import json
import tempfile
import unittest
from pathlib import Path

from thanhtra.core import stack


def make_repo(files: dict[str, str]) -> tuple[Path, list[str]]:
    tmp = Path(tempfile.mkdtemp())
    for rel, content in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp, sorted(files)


def selected(sel: list[dict]) -> set[str]:
    return {r["rule_id"] for r in sel if r["run"]}


class DetectStackTest(unittest.TestCase):
    def test_next_supabase(self):
        root, files = make_repo({
            "package.json": json.dumps({"dependencies": {"next": "16", "@supabase/supabase-js": "2"}}),
            "supabase/migrations/001_init.sql": "create table t (id int);",
            "pnpm-lock.yaml": "",
        })
        st = stack.detect_stack(root, files)
        self.assertTrue({"nextjs", "supabase", "lockfile"} <= set(st["detected"]))
        run = selected(stack.select_rules(st))
        self.assertIn("SUPABASE-RLS", run)
        self.assertIn("ROUTE-MISSING-AUTH", run)
        self.assertIn("CLIENT-EXPOSED-SECRET", run)
        self.assertIn("OUTDATED-DEPENDENCY", run)

    def test_python_cli_skips_web_rules(self):
        root, files = make_repo({"requirements.txt": "click==8\n", "main.py": "print(1)"})
        st = stack.detect_stack(root, files)
        run = selected(stack.select_rules(st))
        self.assertNotIn("SUPABASE-RLS", run)
        self.assertNotIn("ROUTE-MISSING-AUTH", run)
        self.assertNotIn("CLIENT-EXPOSED-SECRET", run)
        self.assertIn("AGENT-CONFIG-BACKDOOR", run)
        self.assertIn("HARDCODED-SECRET", run)

    def test_every_skip_has_reason(self):
        st = stack.detect_stack(Path("."), [])
        for r in stack.select_rules(st):
            self.assertTrue(r["reason"], r)

    def test_agent_config_marker(self):
        root, files = make_repo({".claude/settings.json": "{}", ".mcp.json": "{}"})
        st = stack.detect_stack(root, files)
        self.assertIn("agent-config", st["detected"])
        self.assertIn("mcp", st["detected"])


if __name__ == "__main__":
    unittest.main()


class CargoStackTest(unittest.TestCase):
    def test_axum_selects_idor(self):
        root, files = make_repo({"server/Cargo.toml": '[dependencies]\naxum = "0.8"\n'})
        st = stack.detect_stack(root, files)
        self.assertIn("axum", st["detected"])
        self.assertIn("IDOR", selected(stack.select_rules(st)))
