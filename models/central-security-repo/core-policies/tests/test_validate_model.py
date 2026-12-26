"""Tests for validate_model.py's internet_reachable checks: the warning for an asset behind an
internet-facing one, and the error for a tag outside the tag library, such as a retired one."""
import os
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import validate_model  # noqa: E402


def asset(id_, **fields):
    return {"id": id_, "type": "process", **fields}


def link(target, usage="business"):
    return {"target": target, "usage": usage}


class InternetReachableWarnings(unittest.TestCase):
    def test_an_asset_behind_the_edge_without_the_field_is_flagged(self):
        assets = {"Gateway": asset("gw", internet=True, communication_links={"App": link("app")}),
                  "App": asset("app")}
        warnings = validate_model.internet_reachable_warnings(assets)
        self.assertEqual(len(warnings), 1)
        self.assertIn("'App' receives a link from internet-facing 'Gateway'", warnings[0])

    def test_the_field_or_a_devops_link_silences_the_warning(self):
        assets = {"Gateway": asset("gw", internet=True, communication_links={
                      "App": link("app"), "Logs": link("logs", usage="devops")}),
                  "App": asset("app", internet_reachable=True),
                  "Logs": asset("logs")}
        self.assertEqual(validate_model.internet_reachable_warnings(assets), [])

    def test_links_from_assets_that_are_not_internet_facing_are_ignored(self):
        assets = {"App": asset("app", communication_links={"Db": link("db")}), "Db": asset("db")}
        self.assertEqual(validate_model.internet_reachable_warnings(assets), [])


class SecurityDesignWarnings(unittest.TestCase):
    MODEL = {"security_requirements": {
        "ASVS V6.1: Authentication Documentation": "6.1.1 | Verify ... | 1",
        "ASVS V6.2: Password Security": "Not applicable: every login federates to the IdP.",
    }}
    AREAS = {"Identity", "Data"}

    ELEMENTS = {"Authentication": "Every user and service is authenticated."}

    def warnings(self, rows, area="Identity"):
        return validate_model.security_design_warnings(dict(self.MODEL, security_design={area: rows}), self.AREAS,
                                                       self.ELEMENTS)

    def test_a_well_formed_row_passes(self):
        row = {"name": "SSO", "description": "Users authenticate through the IdP.", "status": "Inherited",
               "requirements": ["ASVS V6.1"], "implementation": "Keycloak."}
        self.assertEqual(self.warnings([row]), [])

    def test_a_library_element_keeps_its_description(self):
        row = {"name": "Authentication", "description": "Confluence users log in through Entra ID.",
               "status": "inherited", "requirements": ["ASVS V6.1"], "implementation": "Entra ID."}
        self.assertEqual(len(self.warnings([row])), 1)
        self.assertIn("changes the library element's description", self.warnings([row])[0])
        row["description"] = "Every user and service is   authenticated."
        self.assertEqual(self.warnings([row]), [], "whitespace and line wrapping do not count as a change")

    def test_each_problem_is_named(self):
        row = {"name": "SSO", "status": "done", "requirements": ["ASVS V6.9", "ASVS V6.2"], "implementation": ""}
        warnings = " | ".join(self.warnings([row], area="Identity Stuff"))
        for expected in ("focus area 'Identity Stuff'", "has no description", "has no implementation", "status 'done'",
                         "'ASVS V6.9', which matches no requirement section",
                         "'ASVS V6.2', which is marked not applicable"):
            self.assertIn(expected, warnings)


class TagsOutsideTheLibrary(unittest.TestCase):
    def test_a_tag_outside_the_library_fails_validation(self):
        with tempfile.TemporaryDirectory() as app:
            fragments = {name: {} for name in validate_model.CANONICAL_FRAGMENTS}
            fragments["03-tags.yml"] = {"tags_available": ["net:internet-reachable", "net:tls-terminator"]}
            fragments["05-tech-assets.yml"] = {"technical_assets": {
                "App": asset("app", out_of_scope=True, tags=["net:internet-reachable", "net:tls-terminator"])}}
            for name, data in fragments.items():
                with open(os.path.join(app, name), "w", encoding="utf-8") as f:
                    yaml.safe_dump(data, f)
            errors, _ = validate_model.validate_app(app)
        self.assertEqual(len(errors), 1)
        self.assertIn("['net:internet-reachable']", errors[0], "the retired tag, and not the library's own")


if __name__ == "__main__":
    unittest.main()
