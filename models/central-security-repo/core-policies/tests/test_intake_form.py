"""Checks that docs/intake-form.html matches the feature checklist it is generated from."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import build_intake_form as bif  # noqa: E402


class IntakeFormTest(unittest.TestCase):
    def test_intake_form_is_current(self):
        with open(bif.OUTPUT, encoding="utf-8") as f:
            current = f.read().replace("\r\n", "\n")
        self.assertEqual(current, bif.build(), "docs/intake-form.html is stale: run build_intake_form.py")

    def test_the_page_loads_nothing_from_outside(self):
        page = bif.build()
        for marker in ("http://", "https://", "<link", "src="):
            self.assertNotIn(marker, page)

    def test_every_option_that_asserts_something_has_a_question(self):
        for area in bif.checklist():
            for item in area["items"]:
                for option in item["options"]:
                    if option["name"] not in ("None", "No"):
                        with self.subTest(feature=item["feature"], option=option["name"]):
                            self.assertTrue(option["ask"].endswith("?"))

    def test_every_gate_is_a_yes_or_no_item(self):
        items = {item["feature"]: item for area in bif.checklist() for item in area["items"]}
        gates = {item["gated_by"] for item in items.values() if item["gated_by"]}
        self.assertTrue(gates)
        for gate in gates:
            with self.subTest(gate=gate):
                self.assertEqual("one", items[gate]["select"])
                self.assertEqual(["Yes", "No"], [o["name"] for o in items[gate]["options"]])
                self.assertIsNone(items[gate]["gated_by"])


if __name__ == "__main__":
    unittest.main()
