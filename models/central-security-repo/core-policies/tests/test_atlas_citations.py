"""Tests for check_atlas_citations.py. They use a small stand-in release, so they need no network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import check_atlas_citations as cac  # noqa: E402

RELEASE = {
    "collection": {"version": "2026.12"},
    "matrix": {
        "tactics": {"AML.TA0004": {"id": "AML.TA0004", "name": "Initial Access"}},
        "techniques": {
            "AML.T0051": {"id": "AML.T0051", "name": "LLM Prompt Injection"},
            "AML.T0051.000": {"id": "AML.T0051.000", "name": "Direct"},
            "AML.T0085.000": {"id": "AML.T0085.000", "name": "RAG Databases"},
            "AML.T0153": {"id": "AML.T0153", "name": "Collect Data from Accelerator Memory"},
        },
    },
    "mitigations": [{"id": "AML.M0030", "name": "Restrict AI Agent Tool Invocation"}],
    "case-studies": [{"id": "AML.CS0037", "name": "Data Exfiltration from a Copilot"}],
}


class TestCheckCitations(unittest.TestCase):
    def setUp(self):
        self.objects = cac.atlas_objects(RELEASE)

    def test_objects_cover_techniques_mitigations_and_case_studies(self):
        self.assertEqual(
            {"AML.T0051", "AML.T0051.000", "AML.T0085.000", "AML.T0153", "AML.M0030",
             "AML.CS0037"},
            set(self.objects))

    def test_matching_citations_report_nothing(self):
        text = ("MITRE ATLAS AML.T0051, AML.T0051.000 (Direct Prompt Injection), AML.T0085.000 "
                "(Data from AI Services: RAG Databases), mitigation AML.M0030 (Restrict AI Agent "
                "Tool Invocation), and AML.CS0037.")
        self.assertEqual(([], []), cac.check_citations(text, self.objects))

    def test_retired_id_is_reported(self):
        missing, renamed = cac.check_citations("AML.T0056 (Extract LLM System Prompt)",
                                               self.objects)
        self.assertEqual(["AML.T0056"], missing)
        self.assertEqual([], renamed)

    def test_changed_name_is_reported(self):
        _, renamed = cac.check_citations("AML.T0153 (Read GPU Memory)", self.objects)
        self.assertEqual(
            [("AML.T0153", "Read GPU Memory", "Collect Data from Accelerator Memory")], renamed)

    def test_added_since_lists_new_techniques_only(self):
        older = {k: v for k, v in self.objects.items() if k != "AML.T0153"}
        self.assertEqual([("AML.T0153", "Collect Data from Accelerator Memory")],
                         cac.added_since(self.objects, older))


class TestReviewedRelease(unittest.TestCase):
    def test_catalog_names_the_reviewed_release(self):
        """The catalog's note and ATLAS_RELEASE are changed together after a review."""
        with open(os.path.join(cac.REPO_ROOT, "docs", "threat-catalog.md"),
                  encoding="utf-8") as handle:
            self.assertIn(f"as of the ATLAS {cac.ATLAS_RELEASE} data", handle.read())


if __name__ == "__main__":
    unittest.main()
