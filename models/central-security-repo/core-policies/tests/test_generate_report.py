"""Finding-class handling in the report: annotate_finding_classes and split_by_finding_class.

generate_report.py keeps its WeasyPrint import commented out with the disabled PDF output. These
tests touch only the data handling, and they stub that module so that restoring the import does
not make them need its native libraries.
"""
import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.modules.setdefault("weasyprint", types.SimpleNamespace(HTML=object, CSS=object))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import generate_report as report  # noqa: E402


def category(slug, *finding_classes, enrichment=None):
    return {"slug": slug, "enrichment": enrichment,
            "findings": [{"finding_class": c} if c else {} for c in finding_classes]}


def req(title):
    return {"title": title, "text": "", "rows": None}


class AbuseCasePairing(unittest.TestCase):
    def test_pairs_on_the_control_id_both_titles_are_keyed_on(self):
        reqs = [req("ASVS V6.3: General Authentication Security"), req("CP-9 / AC-5: Backups"),
                req("AC-6: Least Privilege"), req("SC-7(21): Micro-Segmentation"), req("ASVS V11.1: Inventory")]
        cases = [("ASVS V6.3: Credential Stuffing", "x"), ("CP-9: Ransomware Deletes Backups", "x"),
                 ("AC-6(1): Token Theft", "x"), ("SC-7: Host Pivot", "x"), ("ASVS V11.7: Key Theft", "x")]
        attached, unmapped = report.pair_abuse_cases(reqs, cases)
        self.assertEqual([t for t, _ in attached[0]], ["ASVS V6.3: Credential Stuffing"])
        self.assertEqual([t for t, _ in attached[1]], ["CP-9: Ransomware Deletes Backups"], "any ID in a combined title")
        self.assertEqual([t for t, _ in attached[2]], ["AC-6(1): Token Theft"], "enhancement to its base control")
        self.assertEqual([t for t, _ in attached[3]], ["SC-7: Host Pivot"], "base control to an enhancement")
        self.assertEqual(attached[4], [], "ASVS subsections never pair across numbers")
        self.assertEqual([t for t, _ in unmapped], ["ASVS V11.7: Key Theft"])

    def test_every_abuse_case_lands_exactly_once(self):
        reqs = [req("ASVS V6.3: General Authentication Security")]
        cases = [("ASVS V6.3: Credential Stuffing", "x"), ("ASVS V99.9: Nowhere", "x")]
        groups = report.group_requirements_with_abuse_cases(reqs, cases)
        placed = [t for g in groups for e in g["entries"] for t, _ in e["abuse_cases"]]
        placed += [t for g in groups for t, _ in g["unmapped"]]
        self.assertEqual(sorted(placed), sorted(t for t, _ in cases))

    def test_every_library_abuse_case_pairs_within_its_own_block(self):
        # A model copies a whole domain block, so each abuse case must be answered
        # by a requirement section in that same block.
        import yaml
        library = Path(__file__).resolve().parents[2] / "libraries" / "02-abuse-and-reqs-lib.yml"
        for block in yaml.safe_load(library.read_text(encoding="utf-8"))["categories"]:
            reqs = [req(t) for t in (block.get("security_requirements") or {})]
            _, unmapped = report.pair_abuse_cases(reqs, list((block.get("abuse_cases") or {}).items()))
            with self.subTest(block=block["name"]):
                self.assertEqual([t for t, _ in unmapped], [])

    def test_two_requirements_with_one_control_id_pair_with_the_right_abuse_case(self):
        # The first requirement that carries the control ID takes the abuse case, so the order of
        # the two IR-4 requirements in the library decides the pairing.
        import yaml
        library = Path(__file__).resolve().parents[2] / "libraries" / "02-abuse-and-reqs-lib.yml"
        abuse = "IR-4: Incomplete Credential Rotation After a Breach"
        block = next(b for b in yaml.safe_load(library.read_text(encoding="utf-8"))["categories"]
                     if abuse in (b.get("abuse_cases") or {}))
        titles = list(block["security_requirements"])
        attached, _ = report.pair_abuse_cases([req(t) for t in titles], list(block["abuse_cases"].items()))
        paired = next(titles[i] for i, cases in attached.items() if abuse in [t for t, _ in cases])
        self.assertEqual(paired, "IR-4: Credential Inventory for Incident-Driven Rotation")


class Scoping(unittest.TestCase):
    def test_not_applicable_sections_carry_their_reason(self):
        self.assertEqual(report.not_applicable_reason("Not applicable: every login federates to Entra ID."),
                         "every login federates to Entra ID.")
        self.assertEqual(report.not_applicable_reason("  not applicable:\n  no files are handled"), "no files are handled")
        self.assertEqual(report.not_applicable_reason("6.2.1 | Verify that passwords ... | 1"), "")

    def test_sections_run_from_scoping_to_requirements_to_design(self):
        template = (Path(report.__file__).parent / "templates" / "report.html.jinja").read_text(encoding="utf-8")
        positions = [template.index(f'<section id="{s}"')
                     for s in ("application-features", "security-requirements", "security-design")]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("question_domain_groups", template)

    def test_library_design_elements_and_checklist_load(self):
        import yaml
        libraries = Path(__file__).resolve().parents[2] / "libraries"
        blocks = yaml.safe_load((libraries / "01-metadata-lib.yml").read_text(encoding="utf-8"))["categories"]
        requirement_blocks = yaml.safe_load((libraries / "02-abuse-and-reqs-lib.yml").read_text(encoding="utf-8"))["categories"]
        known = {i for block in requirement_blocks for title in (block.get("security_requirements") or {})
                 for i in report.control_ids(title)}
        elements = [e for block in blocks for e in (block.get("design_elements") or [])]
        features = [f for block in blocks for f in (block.get("features") or [])]
        self.assertEqual(len(elements), 30)
        self.assertEqual(len(features), 31)
        self.assertFalse(any("questions" in block for block in blocks), "the prose questions are retired")
        for element in elements:
            with self.subTest(element=element["name"]):
                self.assertTrue(element["description"] and element["suggested_when"])
                self.assertIsInstance(element["requirements"], list)
                self.assertEqual([i for i in element["requirements"] if i not in known], [],
                                 "every suggested requirement ID names a section in library 02")
        for item in features:
            with self.subTest(feature=item["feature"][:60]):
                self.assertTrue(item.get("affects") and item.get("scoping"), "every item names what it affects and how")
                self.assertIn(item["feature"], report.FEATURE_INDEX)

    def test_confluence_design_rows_use_the_library_vocabulary(self):
        # The fixture shows the intended practice: each row copies a library element's name and
        # description, and only its implementation is specific to the application.
        import yaml
        root = Path(__file__).resolve().parents[2]
        blocks = yaml.safe_load((root / "libraries" / "01-metadata-lib.yml").read_text(encoding="utf-8"))["categories"]
        library = {e["name"]: e["description"] for block in blocks for e in block.get("design_elements") or []}
        model = root.parent / "modular-apps-repo" / "confluence" / "02-abuse-and-reqs.yml"
        design = yaml.safe_load(model.read_text(encoding="utf-8"))["security_design"]
        for area, rows in design.items():
            for row in rows:
                with self.subTest(row=row["name"]):
                    self.assertIn(row["name"], library)
                    self.assertEqual(" ".join(row["description"].split()), library[row["name"]])

    def test_confluence_checklist_items_all_come_from_the_library(self):
        import yaml
        model = Path(__file__).resolve().parents[3] / "modular-apps-repo" / "confluence" / "01-metadata.yml"
        questions = yaml.safe_load(model.read_text(encoding="utf-8"))["questions"]
        for question in questions:
            if question.startswith(report.FEATURE_PREFIX):
                with self.subTest(question=question[:60]):
                    self.assertIn(question[len(report.FEATURE_PREFIX):], report.FEATURE_INDEX)

    def test_every_suggested_when_names_a_real_checklist_option(self):
        import yaml
        library = Path(__file__).resolve().parents[2] / "libraries" / "01-metadata-lib.yml"
        blocks = yaml.safe_load(library.read_text(encoding="utf-8"))["categories"]
        for block in blocks:
            for element in block.get("design_elements") or []:
                when = element["suggested_when"]
                for condition in ([] if when == "always" else when):
                    feature, option = (part.strip() for part in condition.split(":", 1))
                    with self.subTest(element=element["name"], condition=condition):
                        self.assertIn(option, report.FEATURE_INDEX[feature]["options"])

    def test_design_groups_report_the_sections_no_element_cites(self):
        requirements = [
            {"title": "ASVS V6.1: Authentication Documentation", "not_applicable": ""},
            {"title": "ASVS V6.2: Password Security", "not_applicable": "every login federates"},
            {"title": "ASVS V7.1: Session Management Documentation", "not_applicable": ""},
            {"title": "CP-9 / AC-5: Backup Access Separation and Immutability", "not_applicable": ""},
            {"title": "CP-4: Tested Restoration Procedure", "not_applicable": ""},
        ]
        design = {"Identity": [{"name": "SSO", "status": "Inherited", "requirements": ["ASVS V6.1"],
                                "implementation": "Keycloak federates every login.\nMFA is enforced."}],
                  "Recovery": [{"name": "Backups", "status": "implemented", "requirements": ["AC-5"],
                                "implementation": "Immutable vault."}]}
        groups = {g["domain"]: g for g in report.design_groups(design, requirements)}
        self.assertEqual(list(groups), ["Identity", "Recovery"], "focus areas in DOMAIN_ORDER")
        self.assertEqual(groups["Identity"]["gaps"], ["ASVS V7.1: Session Management Documentation"],
                         "V6.2 is not applicable, and V6.1 is cited")
        self.assertEqual(groups["Recovery"]["gaps"], ["CP-4: Tested Restoration Procedure"],
                         "citing either control ID of 'CP-9 / AC-5' covers that section")
        sso = groups["Identity"]["rows"][0]
        self.assertEqual(sso["status"], "Inherited")
        self.assertEqual(sso["implementation"], ["Keycloak federates every login.", "MFA is enforced."])

    def test_feature_checklist_marks_the_selected_options(self):
        rows = report.feature_checklist({
            "Feature: Authentication mechanisms": "enterprise idp, MFA, Smartcards [ANSWER REQUIRED]",
            "Feature: Vendor-hosted or SaaS components": "",
            "Describe how each authentication mechanism is implemented, enforced, and documented": "Via Entra ID.",
        })
        self.assertEqual([r["feature"] for r in rows], ["Authentication mechanisms", "Vendor-hosted or SaaS components"])
        auth, vendor = rows
        self.assertEqual(auth["domain"], "Identity")
        self.assertEqual([o["label"] for o in auth["options"] if o["selected"]], ["Enterprise IdP", "MFA"],
                         "matched to the library's options without regard to case")
        self.assertEqual(auth["unknown"], ["Smartcards"])
        self.assertTrue(auth["confirm"])
        self.assertFalse(vendor["answered"])
        self.assertFalse(vendor["multiple"])

    def test_implied_tags_exist_and_follow_the_selection(self):
        tag_library = (Path(__file__).resolve().parents[2] / "libraries" / "03-tags-lib.yml").read_text(encoding="utf-8")
        known = set(re.findall(r"^  - ([a-z_]+:[a-z0-9-]+)", tag_library, re.M))
        for name, item in report.FEATURE_INDEX.items():
            for option, tags in item["option_tags"].items():
                for tag in tags:
                    with self.subTest(feature=name, option=option):
                        self.assertIn(tag, known)
        rows = report.feature_checklist({"Feature: Content handling": "File uploads, Bulk import or export"})
        self.assertEqual(rows[0]["tags"], ["feature:file-upload-processing", "feature:import-export"])
        self.assertEqual(rows[0]["fields"], ["risk:malware-vector on the data asset that holds the uploaded content"])

    def test_every_checklist_item_has_options_and_a_selection_mode(self):
        for name, item in report.FEATURE_INDEX.items():
            with self.subTest(feature=name):
                self.assertGreaterEqual(len(item["options"]), 2)
                self.assertFalse(any("," in o for o in item["options"]), "options are comma-separated in answers")


class CustomFocusAreas(unittest.TestCase):
    def test_every_custom_category_has_a_focus_area(self):
        import yaml
        library = Path(__file__).resolve().parents[2] / "libraries" / "09-custom-risks-lib.yml"
        ids = {d["id"] for d in yaml.safe_load(library.read_text(encoding="utf-8"))["custom_risk_definitions"].values()}
        domains = report.load_custom_risk_domains()
        self.assertEqual(set(domains), ids, "every category sits under a FOCUS AREA banner")
        self.assertLessEqual(set(domains.values()), set(report.DOMAIN_ORDER))


class ScoredAssets(unittest.TestCase):
    def test_the_asset_table_takes_ratings_and_technologies_from_the_fork(self):
        scored = {"app": {"raa": 41.5, "confidentiality": "restricted", "integrity": "critical",
                          "availability": "important", "technologies": [{"name": "web-application"}, {"name": "vault"}]},
                  "bare": {"raa": 1.0, "confidentiality": "public", "integrity": "archive",
                           "availability": "archive"}}
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "technical-assets.json").write_text(json.dumps(scored), encoding="utf-8")
            loaded = report.load_scored_assets(directory)
        self.assertEqual(loaded["app"], {"raa": 41.5, "confidentiality": "restricted", "integrity": "critical",
                                         "availability": "important", "technology": "web-application, vault"})
        self.assertEqual(loaded["bare"]["technology"], "")

    def test_a_tracking_entry_that_matches_no_finding_is_reported(self):
        model = {"risk_tracking": {"missing-vault@app": {}, "missing-vault@gone": {}, "missing-*@*": {}}}
        self.assertEqual(report.orphaned_tracking_keys(model, [{"synthetic_id": "missing-vault@app"}]),
                         ["missing-vault@gone"])
        self.assertEqual(report.orphaned_tracking_keys({"risk_tracking": None}, []), [])


FORK_SCRIPTS = Path(os.environ.get("THREAGILE_FORK", Path(__file__).resolve().parents[5] / "threagile"),
                    "pkg", "risks", "scripts")


class ForkFocusAreas(unittest.TestCase):
    @unittest.skipUnless(FORK_SCRIPTS.is_dir(), "the Threagile fork is not checked out")
    def test_every_fork_script_rule_has_a_focus_area(self):
        # A rule missing from the map prints its findings under the fallback focus area.
        scripts = {path.stem for path in FORK_SCRIPTS.glob("*.yaml")}
        self.assertEqual(scripts, set(report.THREAGILE_FORK_SCRIPT_DOMAIN_MAP))


class LinkLabels(unittest.TestCase):
    def test_link_shows_its_source_unless_the_source_is_the_row_asset(self):
        titles = {"gw": "App Gateway", "fw": "Azure Firewall", "law": "Log Workspace"}
        self.assertEqual(report.link_label("gw>log-forwarding", "Log Forwarding", "law", titles),
                         "App Gateway → Log Forwarding")
        self.assertEqual(report.link_label("fw>log-forwarding", "Log Forwarding", "fw", titles), "Log Forwarding")
        self.assertEqual(report.link_label("", "", "law", titles), "")
    def test_two_links_between_one_pair_of_assets_keep_their_own_labels(self):
        dot = ('1 -> 2 [ xlabel="jdbc-encrypted" color="#000000" ];\n'
               '1 -> 2 [ xlabel="ssh" color="#000000" ];\n'
               '2 -> 3 [ xlabel="https" ];\n')
        self.assertEqual(report.dfd.parse_dot_edge_xlabels(dot),
                         {("1", "2", 0): "jdbc-encrypted", ("1", "2", 1): "ssh", ("2", "3", 0): "https"})


class FindingClasses(unittest.TestCase):
    def test_class_comes_from_the_findings_then_the_category_export(self):
        from_findings = category("a", "weakness-shown", "weakness-shown")
        from_export = category("b", None)
        mixed = category("c", "weakness-shown", "control-not-evidenced")
        unknown = category("d", None)
        meta = {"b": {"finding_class": "control-not-evidenced"}, "c": {"finding_class": "control-not-evidenced"}}

        report.annotate_finding_classes([from_findings, from_export, mixed, unknown], meta)

        self.assertEqual(from_findings["finding_class"], "weakness-shown")
        self.assertEqual(from_findings["finding_class_label"], "Model Weakness")
        self.assertEqual(from_export["finding_class"], "control-not-evidenced")
        self.assertEqual(mixed["finding_class"], "control-not-evidenced",
                         "findings that disagree fall back to the category's own class")
        self.assertEqual(unknown["finding_class"], "")
        self.assertEqual(unknown["finding_class_label"], "")

    def test_categories_without_a_library_entry_take_the_exported_text(self):
        library = category("a", "weakness-shown", enrichment={"description": "from the library"})
        script = category("b", "weakness-shown")
        undescribed = category("c", "weakness-shown")
        meta = {"a": {"description": "from the export"},
                "b": {"description": "d", "impact": "i", "asvs": "V2", "cheat_sheet": "", "references": "CWE-1",
                      "mitigation": "not report text"},
                "c": {"finding_class": "weakness-shown"}}

        report.fill_missing_enrichment([library, script, undescribed], meta)

        self.assertEqual(library["enrichment"], {"description": "from the library"})
        self.assertEqual(script["enrichment"], {"description": "d", "impact": "i", "asvs": "V2", "references": "CWE-1"})
        self.assertIsNone(undescribed["enrichment"])

    def test_a_finding_with_no_subject_is_named_for_the_system(self):
        merged = report.merge_findings([{"synthetic_id": "untested-incident-response-plan", "title": "t"}], {}, {},
                                       system=report.system_label("Confluence Threat Model"))
        self.assertEqual(merged[0]["most_relevant_technical_asset"], "Confluence System")
        self.assertEqual(report.system_label("  Payroll   threat model "), "Payroll System")
        self.assertEqual(report.system_label("Payroll"), "Payroll System")
        self.assertEqual(report.system_label(None), "Whole System")
        self.assertEqual(report.application_name("Confluence Threat Model"), "Confluence", "the title page's heading")

    def test_mission_criticality_title_reads_both_keys(self):
        self.assertEqual(report.mission_criticality_title({"mission_criticality": "mission-essential"}), "Mission Essential")
        self.assertEqual(report.mission_criticality_title({"business_criticality": "critical"}), "Mission Essential")
        self.assertEqual(report.mission_criticality_title({"business_criticality": "operational"}), "Administrative")

    def test_mission_criticality_table_uses_the_four_levels(self):
        import jinja2
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(Path(report.__file__).parent / "templates")))
        source = env.loader.get_source(env, "report.html.jinja")[0]
        section = source[source.index("<h2>Mission Criticality</h2>"):]
        section = section[:section.index("</table>")]
        html = env.from_string(section).render(mission_criticality="Mission Essential")
        for level in ("Administrative", "Mission Support", "Mission Essential", "Mission Critical"):
            self.assertIn(level, html)
        for old in ("Archive", "Operational", "Important", "Mission-Critical"):
            self.assertNotIn(old, html)
        self.assertIn("<strong>Mission Essential</strong>", html)
        self.assertNotIn("(this model)", html)

    def test_mitigation_leads_with_the_action_and_lists_one_step_per_line(self):
        import jinja2
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(Path(report.__file__).parent / "templates")),
                                 autoescape=True)
        source = env.loader.get_source(env, "report.html.jinja")[0]
        macro = source[source.index("{% macro mitigation("):]
        macro = macro[:macro.index("{% endmacro %}") + len("{% endmacro %}")]
        render = lambda call: " ".join(env.from_string(macro + call).render().split())

        listed = render("{{ mitigation('Do X.', 'Step one.\\n\\nStep two.') }}")
        self.assertIn("<strong>Mitigation:</strong> Do X.</p>", listed)
        self.assertIn("<li>Step one.</li><li>Step two.</li>", listed)

        paragraph = render("{{ mitigation('Do X.', 'One paragraph.') }}")
        self.assertIn("<p>One paragraph.</p>", paragraph)
        self.assertNotIn("<li>", paragraph)

        self.assertIn("<strong>Mitigation:</strong> Only text.", render("{{ mitigation('', 'Only text.') }}"))
        self.assertEqual(render("{{ mitigation('', '') }}"), "")

    def test_markdown_cell_stays_on_one_table_row(self):
        self.assertEqual(report.md_cell("Line one.\n  Line | two."), "Line one. Line \\| two.")
        self.assertEqual(report.md_cell(None), "")

    def test_markdown_writes_a_tag_in_model_text_as_text(self):
        context = {"application_name": "<script>x</script>", "assets": [{"title": "a < b", "rank": 3}]}
        text = report.md_text(context)
        self.assertEqual(text["application_name"], "&lt;script>x&lt;/script>")
        self.assertEqual(text["assets"], [{"title": "a &lt; b", "rank": 3}])
        self.assertEqual(context["application_name"], "<script>x</script>",
                         "the HTML report escapes the same context itself, so it stays unchanged")

    def test_markdown_mitigation_leads_with_the_action_and_lists_one_step_per_line(self):
        import jinja2
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(Path(report.__file__).parent / "templates")),
                                 trim_blocks=True, lstrip_blocks=True)
        source = env.loader.get_source(env, "report.md.jinja")[0]
        macro = source[source.index("{% macro mitigation("):]
        macro = macro[:macro.index("{% endmacro %}") + len("{% endmacro %}")]
        render = lambda call: env.from_string(macro + call).render().strip()

        self.assertEqual(render("{{ mitigation('Do X.', 'Step one.\\n\\nStep two.') }}"),
                         "**Mitigation:** Do X.\n\n- Step one.\n- Step two.")
        self.assertEqual(render("{{ mitigation('Do X.', 'One paragraph.') }}"),
                         "**Mitigation:** Do X.\n\nOne paragraph.")
        self.assertEqual(render("{{ mitigation('', 'Only text.') }}"), "**Mitigation:** Only text.")
        self.assertEqual(render("{{ mitigation('', '') }}"), "")

    def test_html_diagram_embeds_the_svg_and_links_the_zoomable_version(self):
        import base64
        import tempfile
        with tempfile.TemporaryDirectory() as out:
            Path(out, "data-flow-diagram.svg").write_text("<svg/>", encoding="utf-8")
            html = report.diagram_html(out, "data-flow-diagram.svg", "Data-Flow Diagram")
        encoded = base64.b64encode(b"<svg/>").decode("ascii")
        self.assertIn('<a href="data-flow-diagram.html">', html)
        self.assertIn(f'src="data:image/svg+xml;base64,{encoded}"', html)
        self.assertIn('alt="Data-Flow Diagram"', html)

    def test_decision_groups_merge_findings_that_share_a_ticket(self):
        base = {"severity": "elevated", "risk_status": "mitigated", "justification": "Policy.",
                "checked_by": "ISSO", "closed_date": "2026-12-09"}
        findings = [
            {**base, "ticket": "CHG-1", "severity": "high", "most_relevant_technical_asset": "VNet C"},
            {**base, "ticket": "CHG-1", "most_relevant_technical_asset": "VNet A"},
            {**base, "ticket": "CHG-1", "most_relevant_technical_asset": "VNet B"},
            {**base, "ticket": "TBD", "most_relevant_technical_asset": "VNet D"},
            {**base, "ticket": "TBD", "most_relevant_technical_asset": "VNet E"},
        ]
        groups = report.decision_groups(findings)
        self.assertEqual([[(b["severity"], b["assets"]) for b in g["blocks"]] for g in groups],
                         [[("high", ["VNet C"]), ("elevated", ["VNet A", "VNet B"])],
                          [("elevated", ["VNet D"])], [("elevated", ["VNet E"])]])
        self.assertEqual([g["size"] for g in groups], [3, 1, 1])

    def test_logo_is_copied_when_present_and_skipped_when_missing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as out:
            logo = Path(out, "source.svg")
            logo.write_text("<svg/>", encoding="utf-8")
            self.assertEqual(report.copy_logo(str(logo), out), "logo.svg")
            self.assertEqual(Path(out, "logo.svg").read_text(encoding="utf-8"), "<svg/>")
            self.assertIsNone(report.copy_logo(str(Path(out, "missing.svg")), out))
            self.assertIsNone(report.copy_logo(None, out))

    def test_split_keeps_every_category_exactly_once(self):
        cats = [category("w", "weakness-shown"), category("c", "control-not-evidenced"), category("u", None)]
        report.annotate_finding_classes(cats, {})

        weaknesses, controls, unclassified = report.split_by_finding_class(cats)

        self.assertEqual([c["slug"] for c in weaknesses], ["w"])
        self.assertEqual([c["slug"] for c in controls], ["c"])
        self.assertEqual([c["slug"] for c in unclassified], ["u"])


class BackgroundEdges(unittest.TestCase):
    def test_a_telemetry_link_is_background_unless_it_is_also_a_mission_flow(self):
        dfd = report.dfd
        self.assertTrue(dfd.is_background_edge({"telemetry"}))
        self.assertTrue(dfd.is_background_edge({"telemetry", "network"}))
        self.assertFalse(dfd.is_background_edge({"telemetry", "mission"}))
        self.assertFalse(dfd.is_background_edge({"identity"}))

    def test_a_path_telemetry_tag_makes_a_business_link_background(self):
        dfd = report.dfd
        categories = dfd.classify_edge("A", "B", path_tags_by_pair={("A", "B"): {"telemetry"}})
        self.assertTrue(dfd.is_background_edge(categories))
        self.assertFalse(dfd.is_background_edge(dfd.classify_edge("A", "C")))


if __name__ == "__main__":
    unittest.main()
