"""Checks that docs/threat-catalog.md, which is kept by hand, still lists every rule.

The catalog has one row per rule in three layers. The custom layer is checked against
09-custom-risks-lib.yml, and the script layer against the Threagile fork where it is checked out
next to this repository (or at the path in THREAGILE_FORK)."""

import os
import re
import sys
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import generate_report as report  # noqa: E402

FORK_SCRIPTS = Path(os.environ.get("THREAGILE_FORK", HERE.parents[4] / "threagile"), "pkg", "risks", "scripts")
CATALOG = (HERE.parents[3] / "docs" / "threat-catalog.md").read_text(encoding="utf-8")
TABLES = CATALOG[CATALOG.index("\n## Identity"):CATALOG.index("\n## Appendix")]
ROWS = [[cell.strip() for cell in line.strip("|").split("|")] for line in TABLES.splitlines()
        if line.startswith("| ") and not line.startswith("| Threat")]
BY_LAYER = {layer: {row[0]: row for row in ROWS if row[1] == layer} for layer in {row[1] for row in ROWS}}
CUSTOM = yaml.safe_load((report.LIBRARIES_DIR / "09-custom-risks-lib.yml").read_text(encoding="utf-8"))[
    "custom_risk_definitions"]


class ThreatCatalog(unittest.TestCase):
    def test_each_layer_has_the_count_the_summary_states(self):
        counts = {layer: len(rows) for layer, rows in BY_LAYER.items()}
        self.assertEqual(counts, {"Built-in platform rule": 35,
                                  "Extension rule": len(report.THREAGILE_FORK_SCRIPT_DOMAIN_MAP),
                                  "Organization-specific category": len(CUSTOM)})
        for label, layer in (("Built-in rules", "Built-in platform rule"), ("Extension rules", "Extension rule"),
                             ("Organization-specific categories", "Organization-specific category")):
            self.assertIn(f"| {label} | {counts[layer]} |", CATALOG)
        self.assertIn(f"| **Total** | **{len(ROWS)}** |", CATALOG)

    def test_every_custom_category_is_listed_with_its_baseline(self):
        listed = BY_LAYER["Organization-specific category"]
        self.assertEqual(set(listed), set(CUSTOM))
        as_key = lambda cell: cell.lower().replace(" ", "-")
        for title, definition in CUSTOM.items():
            with self.subTest(title):
                self.assertTrue(as_key(listed[title][4]).startswith(definition["baseline_likelihood"]), listed[title][4])
                self.assertTrue(as_key(listed[title][5]).startswith(definition["baseline_impact"]), listed[title][5])

    @unittest.skipUnless(FORK_SCRIPTS.is_dir(), "the Threagile fork is not checked out")
    def test_every_fork_script_rule_is_listed(self):
        titles = {yaml.safe_load(path.read_text(encoding="utf-8"))["title"] for path in FORK_SCRIPTS.glob("*.yaml")}
        self.assertEqual(set(BY_LAYER["Extension rule"]), titles)

    def test_every_built_in_in_the_report_text_library_has_a_focus_area(self):
        self.assertEqual(set(report.load_builtin_risk_defs()), set(report.THREAGILE_BUILTIN_DOMAIN_MAP))


if __name__ == "__main__":
    unittest.main()
