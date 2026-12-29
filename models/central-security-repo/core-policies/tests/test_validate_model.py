"""Tests for validate_model.py: the error for a retired asset field, the security design
warnings, and the error for a tag outside the tag library, such as a retired one."""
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


class RetiredFields(unittest.TestCase):
    def test_an_asset_that_sets_a_retired_field_is_an_error(self):
        assets = {"Gateway": asset("gw", internet=True, communication_links={"App": link("app")}),
                  "App": asset("app", internet_reachable=True)}
        errors = validate_model.retired_field_errors(assets)
        self.assertEqual(len(errors), 1)
        self.assertIn("'App' sets internet_reachable, which is retired", errors[0])

    def test_the_field_set_to_false_is_still_an_error(self):
        errors = validate_model.retired_field_errors({"App": asset("app", internet_reachable=False)})
        self.assertEqual(len(errors), 1)

    def test_an_asset_without_the_field_passes(self):
        assets = {"Gateway": asset("gw", internet=True), "App": asset("app")}
        self.assertEqual(validate_model.retired_field_errors(assets), [])


class IdCase(unittest.TestCase):
    def test_two_ids_that_differ_only_by_case_are_an_error(self):
        model = {"data_assets": {"Records": {"id": "PII"}, "Other records": {"id": "pii"}},
                 "technical_assets": {"App": asset("pii")}}
        errors = validate_model.id_case_errors(model)
        self.assertEqual(len(errors), 1)
        self.assertIn("04-data-assets.yml: the ids ['PII', 'pii'] differ only by case", errors[0])

    def test_an_id_with_capitals_alone_passes(self):
        model = {"data_assets": {"Records": {"id": "PII"}}, "technical_assets": {"App": asset("App")}}
        self.assertEqual(validate_model.id_case_errors(model), [])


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


class ChecklistWarnings(unittest.TestCase):
    ITEMS = [
        {"feature": "Content handling", "options": [
            {"option": "File uploads", "tags": ["feature:file-upload-processing"], "asset_fields": []},
            {"option": "None", "tags": [], "asset_fields": []}]},
        {"feature": "Compute", "options": [
            {"option": "Containers", "tags": [], "asset_fields": [{"machine": "container"}]},
            {"option": "Secrets vault", "tags": [], "asset_fields": [{"technology": "vault"}]},
            {"option": "Virtual machines", "tags": [], "asset_fields": [{"machine": "virtual"}]}]},
    ]

    def warnings(self, answers, assets):
        model = {"questions": {f"Feature: {k}": v for k, v in answers.items()},
                 "technical_assets": assets}
        return validate_model.checklist_warnings(model, self.ITEMS)

    def test_answers_that_match_the_model_pass(self):
        assets = {"App": {"machine": "container", "tags": ["feature:file-upload-processing"]},
                  "Vault": {"machine": "container", "technologies": ["vault"]}}
        self.assertEqual([], self.warnings(
            {"Content handling": "File uploads", "Compute": "containers, Secrets vault [ANSWER REQUIRED]"},
            assets))

    def test_a_selected_option_must_show_in_the_model(self):
        found = self.warnings({"Content handling": "File uploads", "Compute": "Containers"},
                              {"App": {"machine": "virtual"}})
        self.assertEqual(3, len(found))
        self.assertIn("nothing of the application's own carries the tag feature:file-upload-processing", found[0])
        self.assertIn("no asset has machine: container", found[1])
        self.assertIn("'Virtual machines' under 'Compute'", found[2])

    def test_a_tag_or_field_in_the_model_must_be_selected(self):
        assets = {"App": {"machine": "virtual", "technology": "vault",
                          "communication_links": {"x": {"tags": ["feature:file-upload-processing"]}}}}
        found = self.warnings({"Content handling": "None", "Compute": "Virtual machines"}, assets)
        self.assertEqual(2, len(found))
        self.assertIn("the model carries the tag feature:file-upload-processing", found[0])
        self.assertIn("an in-scope asset has technology: vault", found[1])

    def test_an_out_of_scope_asset_does_not_require_a_selection(self):
        assets = {"Partner": {"machine": "container", "out_of_scope": True},
                  "App": {"machine": "virtual"}}
        self.assertEqual([], self.warnings({"Content handling": "None", "Compute": "Virtual machines"},
                                           assets))

    def test_an_out_of_scope_assets_tags_do_not_require_a_selection(self):
        assets = {"Partner": {"id": "partner", "out_of_scope": True, "tags": ["feature:file-upload-processing"],
                              "communication_links": {"x": {"target": "partner",
                                                            "tags": ["feature:file-upload-processing"]}}},
                  "App": {"id": "app", "machine": "virtual"}}
        self.assertEqual([], self.warnings({"Content handling": "None", "Compute": "Virtual machines"},
                                           assets))

    def test_an_out_of_scope_assets_tag_does_not_show_a_selection(self):
        assets = {"Partner": {"id": "partner", "out_of_scope": True, "tags": ["feature:file-upload-processing"]},
                  "App": {"id": "app", "machine": "virtual"}}
        answers = {"Content handling": "File uploads", "Compute": "Virtual machines"}
        found = self.warnings(answers, assets)
        self.assertEqual(1, len(found), found)
        self.assertIn("nothing of the application's own carries the tag feature:file-upload-processing", found[0])
        assets["App"]["tags"] = ["feature:file-upload-processing"]
        self.assertEqual([], self.warnings(answers, assets))

    def test_a_link_into_the_application_requires_a_selection(self):
        assets = {"Partner": {"id": "partner", "out_of_scope": True,
                              "communication_links": {"x": {"target": "app",
                                                            "tags": ["feature:file-upload-processing"]}}},
                  "App": {"id": "app", "machine": "virtual"}}
        found = self.warnings({"Content handling": "None", "Compute": "Virtual machines"}, assets)
        self.assertEqual(1, len(found))
        self.assertIn("the model carries the tag feature:file-upload-processing", found[0])

    def test_a_link_with_no_target_is_not_the_applications(self):
        assets = {"Partner": {"id": "partner", "out_of_scope": True,
                              "communication_links": {"x": {"tags": ["feature:file-upload-processing"]}}},
                  "App": {"machine": "virtual"}}
        self.assertEqual([], self.warnings({"Content handling": "None", "Compute": "Virtual machines"},
                                           assets))

    def test_a_technology_counts_from_either_field(self):
        self.assertTrue(validate_model.asset_matches({"technology": "vault", "technologies": ["hsm"]},
                                                     "technology", "vault"))
        self.assertTrue(validate_model.asset_matches({"technology": "vault", "technologies": ["hsm"]},
                                                     "technology", "hsm"))
        self.assertFalse(validate_model.asset_matches({"technology": "vault"}, "technology", "hsm"))

    def test_data_counts_when_an_in_scope_asset_or_its_link_handles_it(self):
        answers = {"Content handling": "None", "Compute": "Virtual machines"}
        tagged = {"Upload": {"id": "upload", "tags": ["feature:file-upload-processing"]}}
        app, partner = {"id": "app", "machine": "virtual"}, {"id": "partner", "out_of_scope": True}
        sends = {"x": {"target": "partner", "data_assets_sent": ["upload"]}}
        for name, assets, expected in (
                ("an outside party's data", {"App": app, "Partner": dict(partner, data_assets_stored=["upload"])}, 0),
                ("data an in-scope asset stores", {"App": dict(app, data_assets_stored=["upload"])}, 1),
                ("data an in-scope asset's link sends", {"App": dict(app, communication_links=sends), "Partner": partner}, 1)):
            with self.subTest(name):
                found = validate_model.checklist_warnings(
                    {"questions": {f"Feature: {k}": v for k, v in answers.items()},
                     "technical_assets": assets, "data_assets": tagged}, self.ITEMS)
                self.assertEqual(expected, len(found), found)

    def test_a_boundary_or_runtime_counts_when_it_holds_an_in_scope_asset(self):
        answers = {"Content handling": "None", "Compute": "Virtual machines"}
        assets = {"App": {"id": "app", "machine": "virtual"}, "Partner": {"id": "partner", "out_of_scope": True}}
        tag = ["feature:file-upload-processing"]
        for name, extra, expected in (
                ("an outside party's boundary",
                 {"trust_boundaries": {"B": {"id": "b", "tags": tag, "technical_assets_inside": ["partner"]}}}, 0),
                ("a boundary around an in-scope asset",
                 {"trust_boundaries": {"B": {"id": "b", "tags": tag, "technical_assets_inside": ["app"]}}}, 1),
                ("a boundary that nests one around an in-scope asset",
                 {"trust_boundaries": {"Outer": {"id": "outer", "tags": tag, "trust_boundaries_nested": ["inner"]},
                                       "Inner": {"id": "inner", "technical_assets_inside": ["app"]}}}, 1),
                ("an outside party's runtime",
                 {"shared_runtimes": {"R": {"id": "r", "tags": tag, "technical_assets_running": ["partner"]}}}, 0),
                ("a runtime that runs an in-scope asset",
                 {"shared_runtimes": {"R": {"id": "r", "tags": tag, "technical_assets_running": ["app", "partner"]}}}, 1)):
            with self.subTest(name):
                found = validate_model.checklist_warnings(
                    dict({"questions": {f"Feature: {k}": v for k, v in answers.items()},
                          "technical_assets": assets}, **extra), self.ITEMS)
                self.assertEqual(expected, len(found), found)

    def test_a_finding_tag_off_a_technical_asset_is_reported_when_nothing_raises_its_finding(self):
        groups = [{"data:pii"}, {"sec:secrets-broker", "data:credential"},
                  {"cds:submitter"}, {"cds:submitter", "cds:broker"}]
        data = {"data_assets": {"Records": {"id": "records", "tags": ["data:pii", "data:credential", "auth:human"]}}}
        tagged = lambda tags: {"tags": tags, "technical_assets_inside": ["app"], "technical_assets_running": ["app"]}
        for name, assets, extra, expected in (
                ("no asset carries either tag", {"App": {"id": "app"}}, data, ["data:credential", "data:pii"]),
                ("an out-of-scope asset carries them",
                 {"Partner": {"id": "partner", "out_of_scope": True, "tags": ["data:pii", "data:credential"]}},
                 data, ["data:credential", "data:pii"]),
                ("an asset carries the tag", {"App": {"id": "app", "tags": ["data:pii", "data:credential"]}}, data, []),
                ("an asset carries a tag that raises the same finding",
                 {"App": {"id": "app", "tags": ["data:pii", "sec:secrets-broker"]}}, data, []),
                ("another tag raises one of the tag's two findings",
                 {"App": {"id": "app", "tags": ["cds:broker"]}},
                 {"data_assets": {"Records": {"id": "records", "tags": ["cds:submitter"]}}}, ["cds:submitter"]),
                ("the tag sits on a link only",
                 {"App": {"id": "app", "communication_links": {"Send": {"target": "app", "tags": ["data:pii"]}}}},
                 {}, ["data:pii"]),
                ("the tag sits on a boundary only", {"App": {"id": "app"}},
                 {"trust_boundaries": {"Net": tagged(["data:pii"])}}, ["data:pii"]),
                ("the tag sits on a runtime only", {"App": {"id": "app"}},
                 {"shared_runtimes": {"Pool": tagged(["data:pii"])}}, ["data:pii"])):
            with self.subTest(name):
                model = dict({"technical_assets": assets}, **extra)
                found = validate_model.inert_tag_warnings(model, groups)
                self.assertEqual(expected, [w.split()[2] for w in found], found)

    def test_finding_tags_come_from_the_library_triggers_and_the_engine_code(self):
        import inject_risks
        tags = set().union(*inject_risks.finding_tag_groups())
        self.assertIn("data:release-candidate", tags)
        self.assertIn("feature:websocket", tags)

    def test_a_half_written_entry_is_an_error_that_names_it(self):
        asset = {"id": "app", "tags": ["zone:dmz"], "communication_links": {"Call": {"target": "app"}}}
        self.assertEqual([], validate_model.shape_errors(
            {"technical_assets": {"App": asset}, "data_assets": None, "security_design": {"Identity": [{}]}}))
        for name, model, expected in (
                ("an asset with nothing under it", {"technical_assets": {"New": None}}, "'New' has no fields"),
                ("a section that is a list", {"data_assets": ["x"]}, "'data_assets' must map"),
                ("tags written as one string", {"technical_assets": {"App": dict(asset, tags="zone:dmz")}},
                 "'tags' that is not a list"),
                ("a link with nothing under it",
                 {"technical_assets": {"App": dict(asset, communication_links={"Call": None})}}, "link 'Call'"),
                ("a link's data written as one string",
                 {"technical_assets": {"App": dict(asset, communication_links={
                     "Call": {"target": "app", "data_assets_sent": "records"}})}}, "'data_assets_sent'"),
                ("a repeated id", {"technical_assets": {"App": asset, "Copy": dict(asset)}}, "repeats the id 'app'"),
                ("an id written as a list", {"data_assets": {"Records": {"id": ["records"]}}}, "'id' that is not"),
                ("a link target written as a list",
                 {"technical_assets": {"App": dict(asset, communication_links={"Call": {"target": ["app"]}})}},
                 "'target' is not"),
                ("a boundary with nothing under it", {"trust_boundaries": {"Net": None}}, "'Net' has no fields"),
                ("a design row that is a string", {"security_design": {"Identity": ["row"]}}, "must be a list of rows"),
                ("a design row whose requirements is a string",
                 {"security_design": {"Identity": [{"requirements": "AC-2"}]}}, "'requirements' is not a list"),
                ("a design row whose name is a mapping",
                 {"security_design": {"Identity": [{"name": {"a": "b"}}]}}, "'name' is not text"),
                ("a tag written as a mapping", {"tags_available": [{"feature": "oauth"}]}, "'tags_available' must be"),
                ("questions written as a list", {"questions": ["Feature: Compute"]}, "'questions' must map"),
                ("requirements written as a list", {"security_requirements": ["AC-2"]}, "'security_requirements' must map")):
            with self.subTest(name):
                found = validate_model.shape_errors(model)
                self.assertEqual(1, len(found), found)
                self.assertIn(expected, found[0])

    def test_an_unanswered_item_is_reported_once(self):
        found = self.warnings({"Compute": "Virtual machines"},
                              {"App": {"machine": "virtual", "tags": ["feature:file-upload-processing"]}})
        self.assertEqual(["01-metadata.yml: checklist item 'Content handling' is not answered"], found)


class ChecklistLibrary(unittest.TestCase):
    ASSET_FIELDS = {"machine", "technology", "multi_tenant", "internet", "custom_developed_parts"}

    def setUp(self):
        with open(os.path.join(validate_model.LIBRARIES_DIR, "01-metadata-lib.yml"), encoding="utf-8") as f:
            self.features = [item for c in yaml.safe_load(f)["categories"] for item in c.get("features") or []]

    def test_option_keys_and_asset_fields_are_known(self):
        for item in self.features:
            self.assertIn(item.get("answered_by", "security-engineer"), {"security-engineer"}, item["feature"])
            for option in item["options"]:
                if isinstance(option, str):
                    continue
                with self.subTest(feature=item["feature"], option=option["option"]):
                    self.assertLessEqual(set(option), {"option", "ask", "tags", "fields", "asset_fields"})
                    for predicate in option.get("asset_fields") or []:
                        self.assertLessEqual(set(predicate), self.ASSET_FIELDS)
                    if "ask" in option:
                        self.assertTrue(option["ask"].rstrip(".").count("?") >= 1, "ask is a question")

    def test_the_fixtures_agree_with_their_checklists(self):
        for app in sorted(os.listdir(validate_model.APPS_ROOT)):
            with self.subTest(app=app):
                _, warnings = validate_model.validate_app(os.path.join(validate_model.APPS_ROOT, app))
                self.assertEqual([], [w for w in warnings if "checklist" in w or "the model carries" in w
                                      or "an in-scope asset has" in w])


class ChecklistGate(unittest.TestCase):
    ITEMS = [
        {"feature": "Uses AI", "gated_by": None, "options": [
            {"option": "Yes", "tags": [], "asset_fields": []}, {"option": "No", "tags": [], "asset_fields": []}]},
        {"feature": "AI inputs", "gated_by": "Uses AI", "options": [
            {"option": "Prompts", "tags": ["ai:user-prompt-input"], "asset_fields": []},
            {"option": "None", "tags": [], "asset_fields": []}]},
    ]

    def warnings(self, answers, tags=()):
        model = {"questions": {f"Feature: {k}": v for k, v in answers.items()},
                 "technical_assets": {"App": {"tags": list(tags)}}}
        return validate_model.checklist_warnings(model, self.ITEMS)

    def test_a_closed_gate_answers_the_items_behind_it(self):
        self.assertEqual([], self.warnings({"Uses AI": "No"}))
        self.assertEqual([], self.warnings({"Uses AI": False}), "an unquoted No is a YAML boolean")
        self.assertEqual([], self.warnings({"Uses AI": "No", "AI inputs": "None"}))

    def test_an_open_gate_still_needs_each_answer(self):
        self.assertEqual(["01-metadata.yml: checklist item 'AI inputs' is not answered"],
                         self.warnings({"Uses AI": "Yes"}))

    def test_a_closed_gate_conflicts_with_a_selection_or_a_tag(self):
        found = self.warnings({"Uses AI": "No", "AI inputs": "Prompts"}, tags=["ai:user-prompt-input"])
        self.assertEqual(1, len(found))
        self.assertIn("has selections, but 'Uses AI' is answered No", found[0])
        found = self.warnings({"Uses AI": "No"}, tags=["ai:user-prompt-input"])
        self.assertEqual(1, len(found))
        self.assertIn("the model carries the tag ai:user-prompt-input", found[0])
