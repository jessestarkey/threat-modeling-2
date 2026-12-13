"""Checks that docs/rule-reference.md matches what build_rule_reference.py generates.

The rule text partly lives in the Threagile fork, a separate repository, so this test runs only
where the fork is checked out next to this repository (or at the path in THREAGILE_FORK)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import build_rule_reference as brr  # noqa: E402

FORK = os.environ.get("THREAGILE_FORK", brr.DEFAULT_FORK)


class RuleReferenceTest(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(os.path.join(FORK, "pkg", "risks")),
                         "the Threagile fork is not checked out")
    def test_rule_reference_is_current(self):
        with open(brr.OUTPUT, encoding="utf-8") as f:
            current = f.read().replace("\r\n", "\n")
        self.assertEqual(current, brr.build(FORK),
                         "docs/rule-reference.md is stale: run build_rule_reference.py")

    @unittest.skipUnless(os.path.isdir(os.path.join(FORK, "pkg", "risks")),
                         "the Threagile fork is not checked out")
    def test_every_builtin_has_its_go_mitigation(self):
        rules = [r for r in brr.load_rules(FORK) if r["layer"] == "builtin"]
        self.assertEqual(len(rules), 35)
        for r in rules:
            self.assertTrue(r.get("action") and r.get("mitigation"), r["id"])


if __name__ == "__main__":
    unittest.main()
