"""Harness for the custom risk engine (inject_risks.py + 09-custom-risks-lib.yml + 03-tags-lib.yml).

Standard-library unittest on purpose: CI installs only pinned dependencies (pyyaml), and pytest
also discovers and runs these as-is. Run from the repo root:

    python -m unittest discover -s models/central-security-repo/core-policies/tests -v

Most checks here are generic, derived from the library's `triggers` and the engine's own source, so
a new tag-triggered rule is covered the moment it is wired in:
  * every trigger tag fires something on its own, and no tag stops a finding;
  * every injected key has a library definition, and every definition is injected somewhere;
  * every tag the engine reads is documented.
RULE_BEHAVIOUR at the bottom holds explicit per-rule cases; add a row when a rule's trigger is
more specific than "this tag alone".
"""

import contextlib
import io
import re
import sys
import tempfile
import json
import os
import unittest
from unittest import mock
from pathlib import Path

import yaml

CORE_POLICIES = Path(__file__).resolve().parent.parent
LIBRARIES = CORE_POLICIES.parent / "libraries"
sys.path.insert(0, str(CORE_POLICIES))

import inject_risks  # noqa: E402  (needs the sys.path entry above)

ENGINE_SOURCE = (CORE_POLICIES / "inject_risks.py").read_text(encoding="utf-8")
DEFINITIONS = yaml.safe_load((LIBRARIES / "09-custom-risks-lib.yml").read_text(encoding="utf-8"))[
    "custom_risk_definitions"
]
DOCUMENTED_TAGS = set(
    yaml.safe_load((LIBRARIES / "03-tags-lib.yml").read_text(encoding="utf-8"))["tags_available"]
)

# Tag-only categories state their tags in the library, while the rest are branches in the engine,
# so the tag sets below are the union of both.
LIBRARY_TRIGGERS = [(key, trigger) for key, definition in DEFINITIONS.items()
                    for trigger in definition.get("triggers") or []]
LIBRARY_TRIGGER_TAGS = {tag for _, trigger in LIBRARY_TRIGGERS for tag in trigger["tags"]}

TAG_LITERAL = r"'([a-z0-9]+:[a-z0-9.-]+)'"
ENGINE_TAGS = set(re.findall(TAG_LITERAL, ENGINE_SOURCE)) | LIBRARY_TRIGGER_TAGS
# The system-wide checks are a table rather than inject() calls, so they are read from it.
ENGINE_TAGS |= {applies for _, _, applies in inject_risks.SYSTEM_CHECKS if applies != inject_risks.MISSION_ESSENTIAL}
# Every tag the engine reads is a trigger. No tag stops a finding, since a confirmed control is
# recorded in risk_tracking instead (see test_no_tag_stops_a_finding).
TRIGGER_TAGS = ENGINE_TAGS
ENGINE_TAG_PREFIXES = set(re.findall(r"startswith\('([a-z0-9]+:)'\)", ENGINE_SOURCE))
SYSTEM_CHECK_TITLES = {cid for cid, _, _ in inject_risks.SYSTEM_CHECKS}
INJECTED_KEYS = set(re.findall(r'inject\(\s*"([^"]+)"', ENGINE_SOURCE)) | SYSTEM_CHECK_TITLES | {
    key for key, _ in LIBRARY_TRIGGERS}

REQUIRED_FIELDS = (
    "id", "baseline_likelihood", "baseline_impact", "description", "impact",
    "cheat_sheet", "action", "mitigation", "references", "risk_assessment", "false_positives",
    "function", "stride", "cwe", "finding_class",
)
# ASVS 5.0 chapters. An asvs line is optional, but when present it names one or more of these,
# joined by " / " (see risk-methodology.md, ASVS and AISVS references).
ASVS_CHAPTERS = {
    "V1 - Encoding and Sanitization", "V2 - Validation and Business Logic",
    "V3 - Web Frontend Security", "V4 - API and Web Service", "V5 - File Handling",
    "V6 - Authentication", "V7 - Session Management", "V8 - Authorization",
    "V9 - Self-contained Tokens", "V10 - OAuth and OIDC", "V11 - Cryptography",
    "V12 - Secure Communication", "V13 - Configuration", "V14 - Data Protection",
    "V15 - Secure Coding and Architecture", "V16 - Security Logging and Error Handling",
    "V17 - WebRTC",
}
# The AISVS sections, as "C2.1 - Prompt Injection Defenses", taken from library 02's requirement
# keys so a cited section always matches the requirement table it points to.
AISVS_SECTIONS = {
    f"{m[1]} - {m[2]}" for m in re.finditer(
        r'^      "AISVS (C[\d.]+): ([^"]+)": \|',
        (LIBRARIES / "02-abuse-and-reqs-lib.yml").read_text(encoding="utf-8"), re.M)
}
FUNCTIONS = {"business-side", "architecture", "development", "operations"}
STRIDE = {
    "spoofing", "tampering", "repudiation", "information-disclosure", "denial-of-service",
    "elevation-of-privilege",
}

# Definitions deliberately present in the library but not injected by any engine branch.
# Every entry needs a reason; the test fails on a stale entry.
DEFINITIONS_NOT_INJECTED = {}


def probe_asset(tags, **fields):
    """An in-scope physical process, so machine-gated branches can fire too."""
    asset = {
        "id": "probe",
        "type": "process",
        "machine": "physical",
        "technology": "web-application",
        "confidentiality": "confidential",
        "integrity": "critical",
        "availability": "operational",
        "tags": list(tags),
    }
    asset.update(fields)
    return asset


def run_engine(*assets, mission_criticality="mission-support", trust_boundaries=None,
               criticality_key="mission_criticality", raw=False, raa=None, data_assets=None):
    """Run inject_risks on a model of the given assets.

    Returns {category title: {risk name: risk entry}}, i.e. every finding keyed by its category
    and its per-call-site risk name ("<title> at <asset>"). With raw, returns the injected
    categories as written to the model.
    """
    model = {
        "title": "harness",
        criticality_key: mission_criticality,
        "data_assets": data_assets or {},
        "technical_assets": {f"Asset {asset['id']}": asset for asset in assets},
    }
    if trust_boundaries:
        model["trust_boundaries"] = trust_boundaries
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "model.yml"
        output = Path(directory) / "out.yml"
        source.write_text(yaml.safe_dump(model), encoding="utf-8")
        raa_file = None
        if raa is not None:
            raa_file = str(Path(directory) / "raa.json")
            Path(raa_file).write_text(json.dumps({"technical_assets": raa}), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            inject_risks.inject_risks(str(source), str(output), raa_file)
        result = yaml.safe_load(output.read_text(encoding="utf-8"))
    if raw:
        return result.get("custom_risk_categories") or []
    return {
        category["title"]: dict(category.get("risks_identified") or {})
        for category in result.get("custom_risk_categories") or []
    }


def findings(result):
    return {(title, name) for title, risks in result.items() for name in risks}


class LibraryIntegrity(unittest.TestCase):
    def test_every_definition_has_required_fields_and_valid_values(self):
        for key, definition in DEFINITIONS.items():
            with self.subTest(definition=key):
                for field in REQUIRED_FIELDS:
                    self.assertTrue(definition.get(field), f"missing or empty {field!r}")
                self.assertEqual(definition.get("risks_identified"), {}, "risks_identified must be {}")
                self.assertIn(definition["baseline_likelihood"], inject_risks.LIKELIHOOD_ORDER)
                self.assertIn(definition["baseline_impact"], inject_risks.IMPACT_ORDER)
                self.assertIn(definition["function"], FUNCTIONS)
                self.assertIn(definition["stride"], STRIDE)
                self.assertIsInstance(definition["cwe"], int)
                self.assertRegex(definition["id"], r"^[a-z0-9]+(-[a-z0-9]+)*$")

    def test_aisvs_names_aisvs_sections(self):
        self.assertEqual(len(AISVS_SECTIONS), 44)
        for key, definition in DEFINITIONS.items():
            if definition.get("aisvs"):
                with self.subTest(definition=key):
                    self.assertLessEqual(set(definition["aisvs"].split(" / ")), AISVS_SECTIONS)

    def test_asvs_names_asvs_5_chapters(self):
        builtin = yaml.safe_load((LIBRARIES / "10-threagile-builtin-risks-lib.yml")
                                 .read_text(encoding="utf-8"))["builtin_risks"]
        entries = list(DEFINITIONS.items()) + list(builtin.items())
        for key, definition in entries:
            if definition.get("asvs"):
                with self.subTest(definition=key):
                    self.assertLessEqual(set(definition["asvs"].split(" / ")), ASVS_CHAPTERS)

    def test_triggers_are_well_formed(self):
        # The engine's loader stops on a malformed trigger, so loading the library is the check.
        # Risk names must also be unique, since two triggers sharing one would overwrite each
        # other's finding on an asset that matches both.
        loaded = inject_risks.load_risk_definitions()
        self.assertEqual(sum(len(d.get("triggers") or []) for d in loaded.values()), len(LIBRARY_TRIGGERS))
        titles = [trigger["title"] for _, trigger in LIBRARY_TRIGGERS]
        self.assertEqual(sorted({t for t in titles if titles.count(t) > 1}), [])

    def test_engine_only_fields_stay_out_of_the_model(self):
        # Threagile ignores unknown category keys, so a leaked field would not fail there.
        result = run_engine(probe_asset(TRIGGER_TAGS), raw=True)
        self.assertTrue(result)
        for category in result:
            with self.subTest(category=category["title"]):
                self.assertFalse(set(category) & set(inject_risks.ENGINE_ONLY_FIELDS))

    def test_a_category_can_set_its_data_breach_probability(self):
        key = "Unauthorized Marketplace Plugin"
        definitions = inject_risks.load_risk_definitions()
        definitions[key]["data_breach_probability"] = "probable"
        with mock.patch.object(inject_risks, "load_risk_definitions", lambda: definitions):
            result = run_engine(probe_asset(["feature:third-party-plugins", "feature:vdi-path"]))
        self.assertEqual({r["data_breach_probability"] for r in result[key].values()}, {"probable"})
        self.assertEqual({r["data_breach_probability"] for r in result["VDI Clipboard Data Exfiltration"].values()},
                         {"possible"})

    def test_definition_ids_are_unique(self):
        ids = [definition["id"] for definition in DEFINITIONS.values()]
        duplicates = sorted({risk_id for risk_id in ids if ids.count(risk_id) > 1})
        self.assertEqual(duplicates, [])


class EngineMatchesLibrary(unittest.TestCase):
    def test_every_injected_key_has_a_definition(self):
        # A missing key is a KeyError, but only on a model that hits that branch.
        self.assertEqual(sorted(INJECTED_KEYS - set(DEFINITIONS)), [])

    def test_every_definition_is_injected_somewhere(self):
        for key in DEFINITIONS_NOT_INJECTED:
            self.assertIn(key, DEFINITIONS, f"stale DEFINITIONS_NOT_INJECTED entry {key!r}")
            self.assertNotIn(key, INJECTED_KEYS, f"{key!r} is injected now; remove it from the allowlist")
        dead = set(DEFINITIONS) - INJECTED_KEYS - set(DEFINITIONS_NOT_INJECTED)
        self.assertEqual(sorted(dead), [], "library entries no engine branch injects")

    def test_every_tag_the_reference_libraries_name_is_documented_or_native(self):
        # The trigger lists and the feature checklist name tags for authors to apply, and a retired
        # tag there silently stops matching anything.
        native_prefixes = ("technology:", "type:", "machine:", "multi_tenant:")
        for name in ("01-metadata-lib.yml", "02-abuse-and-reqs-lib.yml"):
            lines = (LIBRARIES / name).read_text(encoding="utf-8").split("\n")
            body = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
            named = set(re.findall(r"(?<![\w/.-])([a-z0-9]+:[a-z0-9][a-z0-9.-]*)", body))
            named = {t for t in named if not t.startswith(("http", "https")) and not t.startswith(native_prefixes)}
            with self.subTest(library=name):
                self.assertEqual(sorted(named - DOCUMENTED_TAGS), [], "retired or undocumented tags")

    def test_every_tag_the_engine_reads_is_documented(self):
        self.assertEqual(sorted(ENGINE_TAGS - DOCUMENTED_TAGS), [])
        for prefix in ENGINE_TAG_PREFIXES:
            with self.subTest(prefix=prefix):
                self.assertTrue(
                    any(tag.startswith(prefix) for tag in DOCUMENTED_TAGS),
                    f"no documented tag uses the {prefix!r} prefix the engine matches on",
                )


class TagBehaviour(unittest.TestCase):
    def test_baseline_probe_asset_fires_nothing(self):
        self.assertEqual(run_engine(probe_asset([])), {})

    def test_every_trigger_tag_fires_something_on_its_own(self):
        for tag in sorted(TRIGGER_TAGS):
            with self.subTest(tag=tag):
                self.assertTrue(
                    run_engine(probe_asset([tag])),
                    f"{tag!r} is read as a trigger but injects nothing on its own: dead branch, or "
                    "it needs more context (add a RULE_BEHAVIOUR row and exempt it here)",
                )

    def test_no_tag_stops_a_finding(self):
        # A confirmed control is recorded in risk_tracking, which carries its evidence, so adding a
        # tag to an asset can only add findings. A finding is identified as Threagile identifies
        # it, by its category and asset, since a tag may change the title that an asset's one
        # finding in a category carries. The model is mission-critical with a browser caller, so
        # the branches that read native fields are live as well.
        browser = probe_asset([], id="browser", technology="browser", type="external-entity", out_of_scope=True,
                              communication_links={"Use": link("probe")})

        def run(tags):
            result = run_engine(probe_asset(tags, internet=True, technology="ai-rag-pipeline"), browser,
                                mission_criticality="mission-critical")
            return {(title, risk.get("most_relevant_technical_asset"))
                    for title, risks in result.items() for risk in risks.values()}

        documented = {tag for tag in DOCUMENTED_TAGS if not tag.startswith(("icon:", "path:"))}
        everything = run(documented)
        self.assertTrue(everything)
        for tag in sorted(documented):
            with self.subTest(tag=tag):
                self.assertEqual(sorted(run(documented - {tag}) - everything), [], f"{tag!r} stops a finding")
        self.assertNotIn(" not in tags", ENGINE_SOURCE.replace("'ai:indirect-prompt-input' not in tags", ""))
        self.assertFalse([key for key, trigger in LIBRARY_TRIGGERS if set(trigger) - {"title", "tags"}])

    def test_the_tags_the_code_reads_are_declared(self):
        # validate_model.py warns about a finding tag that sits where the engine does not read it,
        # and it takes the tags from CODE_READ_TAGS and the library triggers.
        start = ENGINE_SOURCE.index("CODE_READ_TAGS = frozenset(")
        code = ENGINE_SOURCE[:start] + ENGINE_SOURCE[ENGINE_SOURCE.index("})", start):]
        named = {tag for tag in re.findall(r"""['"]([a-z]+:[a-z0-9-]+)['"]""", code) if tag in DOCUMENTED_TAGS}
        self.assertEqual(named, set(inject_risks.CODE_READ_TAGS))

    def test_out_of_scope_asset_gets_nothing(self):
        self.assertEqual(run_engine(probe_asset(ENGINE_TAGS, out_of_scope=True)), {})

    def test_every_finding_is_scored_on_the_engine_scales(self):
        for title, risks in run_engine(probe_asset(TRIGGER_TAGS)).items():
            for name, risk in risks.items():
                with self.subTest(finding=name):
                    self.assertIn(risk["severity"], inject_risks.SEVERITY_ORDER)
                    self.assertIn(risk["exploitation_likelihood"], inject_risks.LIKELIHOOD_ORDER)
                    self.assertIn(risk["exploitation_impact"], inject_risks.IMPACT_ORDER)
                    if title in SYSTEM_CHECK_TITLES:
                        self.assertNotIn("most_relevant_technical_asset", risk, "a system-wide finding")
                    else:
                        self.assertEqual(risk["most_relevant_technical_asset"], "probe")


# (description, asset tags, extra asset fields, category title, should fire)
RULE_BEHAVIOUR = [
    ("credential blast radius fires on credential material",
     ["data:credential"], {}, "Undocumented Credential Blast Radius for Incident-Driven Rotation", True),
    ("credential blast radius fires on a secrets broker",
     ["sec:secrets-broker"], {}, "Undocumented Credential Blast Radius for Incident-Driven Rotation", True),
    ("RAG technology alone triggers indirect prompt injection",
     [], {"technology": "ai-rag-pipeline"},
     "Indirect Prompt Injection and Goal Hijack", True),
    ("self-managed hardware needs a physical machine",
     ["mgmt:self-managed-hardware"], {"machine": "virtual"},
     "Self-Managed Boot Integrity Bypass", False),
    ("self-managed hardware fires on a physical machine",
     ["mgmt:self-managed-hardware"], {"machine": "physical"},
     "Self-Managed Boot Integrity Bypass", True),
]


class RuleBehaviour(unittest.TestCase):
    def test_rule_behaviour_table(self):
        for description, tags, fields, title, should_fire in RULE_BEHAVIOUR:
            with self.subTest(case=description):
                self.assertIn(title, DEFINITIONS, "RULE_BEHAVIOUR names an unknown category")
                fired = title in run_engine(probe_asset(tags, **fields))
                self.assertEqual(fired, should_fire)


def likelihood_of(result, title):
    risks = list(result[title].values())
    assert len(risks) == 1, risks
    return risks[0]["exploitation_likelihood"]


def link(target, readonly=False):
    return {"target": target, "readonly": readonly}


def internet_edge(target="probe"):
    """An internet-facing gateway with a business link to the target, which puts the target on an
    open path."""
    return probe_asset([], id="edge", internet=True, technology="gateway",
                       communication_links={"Forward": {"target": target, "usage": "business", "readonly": True}})


class LikelihoodSteps(unittest.TestCase):
    """Steps that branches take from model facts. RAA is pinned (every asset gets the default 1.0,
    one level below baseline) so only the step under test varies."""

    def test_guardrail_on_the_request_path_lowers_prompt_injection(self):
        title = "Direct Prompt Injection and Jailbreak"
        unguarded = run_engine(probe_asset(["ai:user-prompt-input"]))
        guard_calls = run_engine(
            probe_asset(["ai:user-prompt-input"]),
            probe_asset([], id="guard", technology="ai-guardrails", communication_links={"Screen": link("probe")}))
        probe_calls = run_engine(
            probe_asset(["ai:user-prompt-input"], communication_links={"Check": link("guard")}),
            probe_asset([], id="guard", technology="ai-guardrails"))
        self.assertEqual(likelihood_of(unguarded, title), "likely")
        self.assertEqual(likelihood_of(guard_calls, title), "possible")
        self.assertEqual(likelihood_of(probe_calls, title), "possible")

    def test_inline_guardrail_does_not_count_when_another_caller_bypasses_it(self):
        title = "Direct Prompt Injection and Jailbreak"
        bypassed = run_engine(
            probe_asset(["ai:user-prompt-input"]),
            probe_asset([], id="guard", technology="ai-guardrails", communication_links={"Screen": link("probe")}),
            probe_asset([], id="ui", communication_links={"Direct": link("probe")}))
        self.assertEqual(likelihood_of(bypassed, title), "likely")

    def test_guardrail_also_lowers_indirect_injection_from_technology(self):
        title = "Indirect Prompt Injection and Goal Hijack"
        unguarded = run_engine(probe_asset([], technology="ai-rag-pipeline"))
        guarded = run_engine(
            probe_asset([], technology="ai-rag-pipeline", communication_links={"Check": link("guard")}),
            probe_asset([], id="guard", technology="ai-guardrails"))
        self.assertEqual(likelihood_of(unguarded, title), "likely")
        self.assertEqual(likelihood_of(guarded, title), "possible")

    def test_memory_written_from_outside_its_boundary_raises_likelihood(self):
        title = "Agent Memory and Context Poisoning"
        boundaries = {"Core": {"id": "core", "technical_assets_inside": ["probe", "inside"]},
                      "Partner": {"id": "partner", "technical_assets_inside": ["outside"]}}
        writer_inside = run_engine(
            probe_asset(["ai:agent-memory"]),
            probe_asset([], id="inside", communication_links={"Write": link("probe")}),
            trust_boundaries=boundaries)
        writer_outside = run_engine(
            probe_asset(["ai:agent-memory"]),
            probe_asset([], id="outside", communication_links={"Write": link("probe")}),
            trust_boundaries=boundaries)
        reader_outside = run_engine(
            probe_asset(["ai:agent-memory"]),
            probe_asset([], id="outside", communication_links={"Read": link("probe", readonly=True)}),
            trust_boundaries=boundaries)
        self.assertEqual(likelihood_of(writer_inside, title), "unlikely")
        self.assertEqual(likelihood_of(writer_outside, title), "possible")
        self.assertEqual(likelihood_of(reader_outside, title), "unlikely")

    def test_code_execution_without_isolation_raises_likelihood(self):
        title = "Unexpected Code Execution and Weak Sandbox"
        # Only an explicitly physical machine steps up: a VM is an isolation boundary, and a
        # missing machine says nothing (2026-11-18 review).
        for machine, expected in (("physical", "likely"), ("virtual", "possible"), (None, "possible"),
                                  ("container", "possible"), ("serverless", "possible")):
            with self.subTest(machine=machine):
                asset = probe_asset(["ai:code-execution"], machine=machine)
                if machine is None:
                    del asset["machine"]
                result = run_engine(asset)
                self.assertEqual(likelihood_of(result, title), expected)



class ReviewRegressions(unittest.TestCase):
    """Cases the independent review reproduced as wrong output."""

    def test_an_asset_keeps_one_finding_per_category(self):
        # Threagile identifies a finding by its category and asset, so two conditions that both
        # hold on one asset must not give two findings under two titles.
        for name, asset in (
                ("three AI technologies", probe_asset([], technologies=[
                    "ai-agent-orchestrator", "ai-rag-pipeline", "ai-multi-agent-gateway"])),
                ("both submitter roles", probe_asset(["cds:low-side-submitter", "cds:high-side-submitter"]))):
            with self.subTest(name):
                result = run_engine(asset, raw=True)
                self.assertTrue(result)
                for category in result:
                    risks = category.get("risks_identified") or {}
                    assets = [risk.get("most_relevant_technical_asset") for risk in risks.values()]
                    self.assertEqual(len(assets), len(set(assets)), sorted(risks))

    def test_tagged_rag_pipeline_gets_one_indirect_injection_finding(self):
        result = run_engine(probe_asset(["ai:indirect-prompt-input"], technology="ai-rag-pipeline"))
        self.assertEqual(len(result["Indirect Prompt Injection and Goal Hijack"]), 1)

    def test_memory_outside_step_does_not_stack_with_an_open_path(self):
        title = "Agent Memory and Context Poisoning"
        boundaries = {"Core": {"id": "core", "technical_assets_inside": ["probe"]},
                      "DMZ": {"id": "dmz", "technical_assets_inside": ["outside"]}}
        tagged = run_engine(
            probe_asset(["ai:agent-memory"]), internet_edge(),
            probe_asset([], id="outside", communication_links={"Write": link("probe")}),
            trust_boundaries=boundaries)
        # Baseline possible, RAA pinned low (-1), open path +1, outside writer suppressed: possible.
        self.assertEqual(likelihood_of(tagged, title), "possible")

    def test_a_direct_asset_and_an_open_path_asset_take_the_internet_step(self):
        title = "Agent Memory and Context Poisoning"
        plain = likelihood_of(run_engine(probe_asset(["ai:agent-memory"])), title)
        edge = likelihood_of(run_engine(probe_asset(["ai:agent-memory"], internet=True)), title)
        behind = likelihood_of(run_engine(probe_asset(["ai:agent-memory"]), internet_edge()), title)
        # Baseline possible, RAA pinned low (-1): unlikely, and one step up for either grade.
        self.assertEqual((plain, edge, behind), ("unlikely", "possible", "possible"))

    def test_a_writer_on_an_open_path_is_an_outside_writer(self):
        title = "Agent Memory and Context Poisoning"
        boundaries = {"Core": {"id": "core", "technical_assets_inside": ["probe", "api"]}}
        def result(edge_target):
            return run_engine(
                probe_asset(["ai:agent-memory"]),
                probe_asset([], id="user", internet=True, out_of_scope=True, technology="browser",
                            communication_links={"a": {"target": "gateway", "usage": "business"}}),
                probe_asset([], id="gateway", internet=True, technology="waf",
                            communication_links={"a": {"target": edge_target, "usage": "business"}}),
                probe_asset([], id="api", technology="web-service-rest", communication_links={"Write": link("probe")}),
                probe_asset([], id="other", technology="web-service-rest"),
                trust_boundaries=boundaries)
        # The API shares the memory's boundary and is no frontend, so only the open path makes it
        # an outside writer.
        self.assertEqual(likelihood_of(result("other"), title), "unlikely")
        self.assertEqual(likelihood_of(result("api"), title), "possible")

    def test_internal_backend_in_another_boundary_is_not_an_outside_writer(self):
        title = "Agent Memory and Context Poisoning"
        boundaries = {"Core": {"id": "core", "technical_assets_inside": ["probe"]},
                      "Partner": {"id": "partner", "technical_assets_inside": ["backend"]}}
        result = run_engine(
            probe_asset(["ai:agent-memory"]),
            probe_asset([], id="backend", technology="web-service-rest", communication_links={"Write": link("probe")}),
            trust_boundaries=boundaries)
        self.assertEqual(likelihood_of(result, title), "unlikely")

    def test_execution_environment_boundaries_are_looked_through(self):
        title = "Agent Memory and Context Poisoning"
        boundaries = {"VPC": {"id": "vpc", "type": "network-cloud-provider", "trust_boundaries_nested": ["pod-a", "pod-b"]},
                      "PodA": {"id": "pod-a", "type": "execution-environment", "technical_assets_inside": ["probe"]},
                      "PodB": {"id": "pod-b", "type": "execution-environment", "technical_assets_inside": ["ui"]}}
        result = run_engine(
            probe_asset(["ai:agent-memory"]),
            probe_asset([], id="ui", communication_links={"Write": link("probe")}),
            trust_boundaries=boundaries)
        self.assertEqual(likelihood_of(result, title), "unlikely", "same network boundary: not outside")

    def test_technologies_list_is_read(self):
        asset = probe_asset([])
        del asset["technology"]
        asset["technologies"] = ["ai-rag-pipeline"]
        self.assertIn("Indirect Prompt Injection and Goal Hijack", run_engine(asset))

    def test_self_managed_segmentation_leaves_containers_to_the_fork(self):
        # 2026-11-18 review: the fork's missing-network-micro-segmentation owns containers.
        title = "No Macro or Micro-Segmentation of Self-Managed Network"
        tags = ["mgmt:self-managed-network"]
        self.assertIn(title, run_engine(probe_asset(tags, machine="virtual")))
        self.assertNotIn(title, run_engine(probe_asset(tags, machine="container")))

    def test_native_triggers_replace_tags_that_restated_the_model(self):
        # 2026-11-18 review: these read the model's own fields instead of (or before) a tag.
        dns, ids = "Dangling DNS Record and Subdomain Takeover", "Network Intrusion Detection and Traffic Anomaly Blind Spot"
        public_side = probe_asset([], id="user", type="external-entity", out_of_scope=True,
                                  communication_links={"Use": link("probe")})
        internal = probe_asset([], id="svc", communication_links={"Call": link("probe")})
        for title in (dns, ids):
            with self.subTest(title=title):
                self.assertIn(title, run_engine(probe_asset([], internet=True), public_side), "public endpoint")
                self.assertNotIn(title, run_engine(probe_asset([], internet=True), internal),
                                 "internet-connected but only called internally (an egress firewall)")
        self.assertNotIn(dns, run_engine(probe_asset(["zone:dmz"]), public_side), "not internet-facing itself")

        cors = "Permissive CORS and Missing Browser Framing/Content Policy"
        self.assertIn(cors, run_engine(probe_asset([]), probe_asset([], id="c", technology="browser",
                                                                    communication_links={"Use": link("probe")})))
        for caller in (probe_asset([], id="c", technology="desktop", used_as_client_by_human=True,
                                   communication_links={"Use": link("probe")}), internal):
            self.assertNotIn(cors, run_engine(probe_asset([]), caller), "CORS and framing are browser mechanisms")

        ws = "WebSocket Origin Validation and Authentication Gaps"
        socket_link = {"target": "probe", "protocol": "wss"}
        self.assertIn(ws, run_engine(probe_asset([]), probe_asset([], id="c", communication_links={"Socket": socket_link})))
        self.assertIn(ws, run_engine(probe_asset(["feature:websocket"])), "tag fallback where the protocol isn't modeled")

        search = "Search Index Abuse and Data Exposure"
        result = run_engine(probe_asset(["feature:search-index"], communication_links={"Query": link("engine")}),
                            probe_asset([], id="engine", technology="search-engine"))
        self.assertEqual([name.split(" at ")[-1] for name in result[search]], ["Asset engine"],
                         "the modeled search engine carries it, not also every app that queries it")
        self.assertIn(search, run_engine(probe_asset(["feature:search-index"])), "search built into the app")

    def test_direct_admin_waiver_defers_to_the_built_in_where_it_fires(self):
        # 2026-11-18: no second finding where the built-in unguarded-access-from-internet already
        # raises the exposure; still raised where the built-in stays silent.
        title = "Policy Exception: Direct Admin Access"
        tags = ["exception:direct-admin-access"]

        def internet_admin(vpn=False, type="external-entity"):
            return probe_asset([], id="admin", internet=True, type=type,
                               communication_links={"SSH": {"target": "probe", "vpn": vpn}})

        self.assertNotIn(title, run_engine(probe_asset(tags), internet_admin()),
                         "confidential VM reached from an internet-side caller: the built-in covers it")
        self.assertIn(title, run_engine(probe_asset(tags), internet_admin(type="process")),
                      "an in-scope internet-facing component calling inward: the built-in skips it (2026-11-20)")
        self.assertIn(title, run_engine(probe_asset(tags, confidentiality="internal", integrity="operational"),
                                        internet_admin()), "lower-value VM: the built-in's rating gate skips it")
        self.assertIn(title, run_engine(probe_asset(tags)), "admin path not modeled as a link")
        self.assertIn(title, run_engine(probe_asset(tags), internet_admin(vpn=True)), "the built-in skips VPN links")

    def test_incident_response_checks_apply_at_mission_essential_and_above(self):
        # 2026-11-18: model-level mission criticality on its own four-value scale.
        title = "Untested Incident Response Plan"
        for value, applies in (("administrative", False), ("mission-support", False),
                               ("mission-essential", True), ("mission-critical", True)):
            with self.subTest(value=value):
                result = run_engine(probe_asset([]), mission_criticality=value)
                self.assertEqual(title in result, applies)
        for value, applies in (("important", False), ("critical", True), ("mission-critical", True)):
            with self.subTest(older=value):
                result = run_engine(probe_asset([]), mission_criticality=value, criticality_key="business_criticality")
                self.assertEqual(title in result, applies, "the older key and values still work through the mapping")

    def test_program_incident_response_checks_land_once_per_model(self):
        title = "Untested Incident Response Plan"
        assets = [probe_asset([], id="edge", internet=True, availability="operational"),
                  probe_asset([], id="db", availability="mission-critical"),
                  probe_asset([], id="app")]
        result = run_engine(*assets, mission_criticality="mission-essential")
        risks = list(result[title].values())
        self.assertEqual(len(risks), 1, "one finding for the program, not one per asset")
        self.assertNotIn("most_relevant_technical_asset", risks[0], "the system's finding, not any one asset's")
        self.assertEqual(risks[0]["exploitation_likelihood"], "possible",
                         "the baseline, with no RAA or internet step, as in the fork's whole-model checks")
        self.assertEqual(risks[0]["exploitation_impact"], "high",
                         "Medium plus the highest availability step in the system (the mission-critical db)")

    def test_one_pia_for_the_system_wherever_it_processes_pii(self):
        title = "Missing Privacy Impact Assessment"
        assets = [probe_asset(["data:pii"], id="app", confidentiality="restricted"),
                  probe_asset(["data:pii"], id="db", confidentiality="strictly-confidential"),
                  probe_asset([], id="cache")]
        risks = list(run_engine(*assets)[title].values())
        self.assertEqual(len(risks), 1, "one PIA covers the system, not one per PII asset")
        self.assertNotIn("most_relevant_technical_asset", risks[0])
        self.assertEqual(risks[0]["exploitation_impact"], "medium",
                         "the Low baseline plus the highest confidentiality step among the PII assets (db)")
        self.assertNotIn(title, run_engine(probe_asset([]), probe_asset([], id="db")), "no PII, no PIA")

    def test_wireless_and_routing_findings_land_once_per_network(self):
        # 2026-11-18 review: rogue AP and RPKI are properties of the network, not of each workload.
        tags = ["mgmt:self-managed-network"]
        boundaries = {"Core": {"id": "core", "type": "network-on-prem", "technical_assets_inside": ["app", "db", "proxy"]},
                      "Branch": {"id": "branch", "type": "network-on-prem", "technical_assets_inside": ["b-app", "b-svc"]}}
        result = run_engine(
            probe_asset(tags, id="app"), probe_asset(tags, id="db"),
            probe_asset(tags, id="proxy", technology="reverse-proxy"),
            probe_asset(tags, id="b-svc"), probe_asset(tags, id="b-app"),
            trust_boundaries=boundaries)
        for title in ("Rogue Access Point and Evil-Twin Credential Harvesting on Self-Managed Wireless",
                      "Missing Route Origin Validation on Self-Managed External Routing"):
            with self.subTest(title=title):
                self.assertEqual(sorted(result[title]), sorted([
                    next(name for name in result[title] if name.endswith("at Asset proxy")),
                    next(name for name in result[title] if name.endswith("at Asset b-app")),
                ]), "core: on its edge asset (the reverse proxy); branch: no edge asset, so the first tagged asset by id")
                self.assertEqual(len(result[title]), 2)
        self.assertEqual(len(result["No Macro or Micro-Segmentation of Self-Managed Network"]), 5,
                         "segmentation stays per workload (every non-container asset)")

    def test_agent_indirect_injection_needs_a_content_source(self):
        # 2026-11-18 noise review: an agent inherits indirect injection only when it reads content
        # (retrieval, tool results, other agents, anything external), not unconditionally.
        title = "Indirect Prompt Injection and Goal Hijack"
        own_stores_only = run_engine(
            probe_asset([], technology="ai-agent-orchestrator",
                        communication_links={"Complete": link("llm"), "Save": link("db")}),
            probe_asset([], id="llm", technology="ai-llm-endpoint"),
            probe_asset([], id="db", technology="database", type="datastore"))
        self.assertNotIn(title, own_stores_only, "talks only to its LLM and its own database")
        for source, technology, extra in (("vectors", "ai-vector-store", {}),
                                          ("tools", "ai-tool-server", {}),
                                          ("web", "web-server", {"out_of_scope": True})):
            with self.subTest(source=source):
                result = run_engine(
                    probe_asset([], technology="ai-agent-orchestrator",
                                communication_links={"Read": link(source, readonly=True)}),
                    probe_asset([], id=source, technology=technology, **extra))
                self.assertIn(title, result)

    def test_agent_exfiltration_path_needs_sensitive_data_and_an_outbound_channel(self):
        title = "Agent Data Exfiltration Path"

        def agent(links, **fields):
            return probe_asset([], technology="ai-agent-orchestrator", communication_links=links, **fields)

        vectors = probe_asset([], id="vectors", technology="ai-vector-store")
        web = probe_asset([], id="web", technology="web-server", out_of_scope=True)
        both = {"Retrieve": link("vectors", readonly=True), "Search": link("web", readonly=True)}
        self.assertIn(title, run_engine(agent(both), vectors, web), "a read-only lookup is still a channel")
        self.assertNotIn(title, run_engine(agent(both, confidentiality="internal"), vectors, web),
                         "nothing sensitive to send")
        self.assertNotIn(title, run_engine(agent({"Retrieve": link("vectors", readonly=True)}), vectors),
                         "no channel out of the system")

    def test_agent_exfiltration_path_follows_an_in_scope_tool_server(self):
        title = "Agent Data Exfiltration Path"
        agent = probe_asset([], technology="ai-agent-orchestrator", communication_links={"Tools": link("tools")})
        partner = probe_asset([], id="partner", technology="web-service-rest", out_of_scope=True)
        reaching_out = probe_asset([], id="tools", technology="ai-tool-server",
                                   communication_links={"Call": link("partner")})
        staying_in = probe_asset([], id="tools", technology="ai-tool-server",
                                 communication_links={"Call": link("db")})
        database = probe_asset([], id="db", technology="database", type="datastore")
        self.assertIn(title, run_engine(agent, reaching_out, partner))
        self.assertNotIn(title, run_engine(agent, staying_in, database))

    def test_a_call_to_the_model_is_not_an_exfiltration_channel(self):
        # An out-of-scope model endpoint is governed by the third-party model API rule instead.
        agent = probe_asset([], technology="ai-agent-orchestrator", communication_links={"Complete": link("llm")})
        llm = probe_asset([], id="llm", technology="ai-llm-endpoint", out_of_scope=True)
        self.assertNotIn("Agent Data Exfiltration Path", run_engine(agent, llm))

    def test_one_pqc_migration_plan_finding_for_a_system_that_terminates_tls(self):
        title = "Missing Post-Quantum Cryptography Migration Plan"
        result = run_engine(probe_asset(["net:tls-terminator"]), probe_asset(["net:tls-terminator"], id="second"))
        self.assertEqual(list(result[title]), ["Missing PQC Migration Plan Risk for harness System"])
        self.assertNotIn(title, run_engine(probe_asset([])))


FORK_TECHNOLOGIES = os.path.join(
    os.environ.get("THREAGILE_FORK", os.path.join(os.path.dirname(__file__), *[".."] * 5, "threagile")),
    "pkg", "types", "technologies.yaml")


class ForkReadsNoTag(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(FORK_TECHNOLOGIES), "the Threagile fork is not checked out")
    def test_no_fork_rule_names_a_documented_tag(self):
        # A rule that reads a tag belongs in this engine, where test_no_tag_stops_a_finding covers
        # it. The fork's rules read native model fields only.
        rules = Path(FORK_TECHNOLOGIES).parents[1] / "risks"
        sources = [path for pattern in ("builtin/*.go", "scripts/*.yaml") for path in rules.glob(pattern)
                   if not path.name.endswith("_test.go")]
        self.assertTrue(sources)
        for path in sources:
            text = path.read_text(encoding="utf-8")
            self.assertEqual(sorted(tag for tag in DOCUMENTED_TAGS if tag in text), [], path.name)


class OpenPathWalk(unittest.TestCase):
    """derive_internet_reachable, which mirrors the fork's applyOpenPath."""

    @staticmethod
    def model(*assets):
        return {"technical_assets": {a["id"]: a for a in assets}}

    @staticmethod
    def business(target):
        return {"target": target, "usage": "business"}

    def test_the_walk_passes_forwarding_assets_and_stops_at_the_first_application(self):
        reachable = inject_risks.derive_internet_reachable(self.model(
            probe_asset([], id="edge", internet=True, technology="waf",
                        communication_links={"a": self.business("proxy"),
                                             "b": {"target": "build", "usage": "devops"}}),
            probe_asset([], id="proxy", technology="reverse-proxy", communication_links={"a": self.business("app")}),
            probe_asset([], id="app", communication_links={"a": self.business("database")}),
            probe_asset([], id="database", technology="database"),
            probe_asset([], id="build", technology="build-pipeline")))
        self.assertEqual(reachable, {"proxy", "app"})

    def test_an_in_scope_application_that_sets_internet_ends_its_own_path(self):
        reachable = inject_risks.derive_internet_reachable(self.model(
            probe_asset([], id="site", internet=True, communication_links={"a": self.business("database")}),
            probe_asset([], id="database", technology="database"),
            probe_asset([], id="client", internet=True, out_of_scope=True, technology="browser",
                        communication_links={"a": self.business("desktop")}),
            probe_asset([], id="desktop"),
            probe_asset([], id="partner", internet=True, type="external-entity",
                        communication_links={"a": {"target": "api", "usage": "business "}}),
            probe_asset([], id="api")))
        self.assertEqual(reachable, {"desktop", "api"})

    @unittest.skipUnless(os.path.isfile(FORK_TECHNOLOGIES), "the Threagile fork is not checked out")
    def test_the_forwarding_set_matches_the_fork_catalog(self):
        with open(FORK_TECHNOLOGIES, encoding="utf-8") as f:
            catalog = yaml.safe_load(f)
        marked = {name for name, entry in catalog.items()
                  if (entry.get("attributes") or {}).get("open_path_forwarding")}
        self.assertEqual(inject_risks.OPEN_PATH_FORWARDING_TECHNOLOGIES, marked)

    def test_a_cycle_through_forwarding_assets_ends(self):
        reachable = inject_risks.derive_internet_reachable(self.model(
            probe_asset([], id="edge", internet=True, technology="gateway", communication_links={"a": self.business("a")}),
            probe_asset([], id="a", technology="load-balancer", communication_links={"a": self.business("b")}),
            probe_asset([], id="b", technology="load-balancer",
                        communication_links={"a": self.business("a"), "b": self.business("edge")})))
        self.assertEqual(reachable, {"a", "b"})

    def test_the_fork_output_sets_the_raa_and_overrides_the_local_walk(self):
        title = "Agent Memory and Context Poisoning"
        # Without the file, the walk finds no exposure and the asset takes the lowest RAA, which
        # steps down: unlikely. The file gives a high RAA (+1) and exposure (+1) on the baseline
        # of possible.
        local = likelihood_of(run_engine(probe_asset(["ai:agent-memory"])), title)
        fork = likelihood_of(run_engine(probe_asset(["ai:agent-memory"]),
                                        raa={"probe": fork_entry(raa=55.0, internet_exposed=True)}), title)
        self.assertEqual((local, fork), ("unlikely", "very-likely"))

    def test_a_file_that_does_not_cover_the_model_is_an_error(self):
        without_ratings = {"probe": {"raa": 20.0, "internet_exposed": True}}
        for raa in ({}, {"probe": {"internet_exposed": True}}, without_ratings):
            with self.subTest(raa=raa), self.assertRaises(SystemExit) as raised:
                run_engine(probe_asset([]), raa=raa)
            self.assertIn("has no RAA or ratings for probe", str(raised.exception))


def fork_entry(**fields):
    """One asset's entry in the fork's analyze-raa output, at the probe asset's ratings."""
    return {"raa": 20.0, "internet_exposed": False, "confidentiality": "confidential",
            "integrity": "critical", "availability": "operational", **fields}


def impact_of(result, title):
    risks = list(result[title].values())
    assert len(risks) == 1, risks
    return risks[0]["exploitation_impact"]


class RaisedRatings(unittest.TestCase):
    """The Impact step reads the asset's ratings as raised to its data, as the fork's rules do."""
    TITLE = "Agent Memory and Context Poisoning"
    SECRET = {"Secret": {"id": "secret", "confidentiality": "strictly-confidential",
                         "integrity": "mission-critical", "availability": "mission-critical"}}

    def low_asset(self, **fields):
        return probe_asset(["ai:agent-memory"], confidentiality="internal", integrity="operational",
                           availability="operational", **fields)

    def test_ranks_rise_to_stored_processed_and_link_data(self):
        model = {"data_assets": self.SECRET, "technical_assets": {
            "a": self.low_asset(id="plain"),
            "b": self.low_asset(id="stores", data_assets_stored=["secret"]),
            "c": self.low_asset(id="processes", data_assets_processed=["secret"]),
            "d": self.low_asset(id="sends", communication_links={
                "x": {"target": "plain", "data_assets_sent": ["secret"]}})}}
        ranks = inject_risks.raised_cia_ranks(model)
        self.assertEqual(ranks["plain"], (1, 1, 1), "a link's target is not raised by the link")
        for asset in ("stores", "processes", "sends"):
            self.assertEqual(ranks[asset], (4, 4, 4), asset)

    def test_each_dimension_rises_on_its_own_and_received_data_counts(self):
        uneven = {"Uneven": {"id": "uneven", "confidentiality": "public",
                             "integrity": "mission-critical", "availability": "archive"}}
        model = {"data_assets": uneven, "technical_assets": {
            "a": self.low_asset(id="receives", communication_links={
                "x": {"target": "other", "data_assets_received": ["uneven"]}, "y": None}),
            "b": self.low_asset(id="other", data_assets_processed=["no-such-data"])}}
        ranks = inject_risks.raised_cia_ranks(model)
        self.assertEqual(ranks["receives"], (1, 4, 1))
        self.assertEqual(ranks["other"], (1, 1, 1))

    def test_the_waiver_gate_reads_the_raised_rank(self):
        title = "Policy Exception: Direct Admin Access"
        admin = probe_asset([], id="admin", internet=True, type="external-entity",
                            communication_links={"SSH": {"target": "probe", "vpn": False}})
        low = dict(confidentiality="internal", integrity="operational")
        tags = ["exception:direct-admin-access"]
        self.assertIn(title, run_engine(probe_asset(tags, **low), admin),
                      "a lower-value VM: the built-in's rating gate skips it")
        self.assertNotIn(title, run_engine(probe_asset(tags, data_assets_processed=["secret"], **low), admin,
                                           data_assets=self.SECRET),
                         "the data lifts the VM over the gate, so the built-in covers it")

    def test_a_system_check_takes_the_raised_rank(self):
        title = "Missing Post-Quantum Cryptography Migration Plan"
        low = dict(confidentiality="internal", integrity="operational", availability="operational")
        declared = impact_of(run_engine(probe_asset(["net:tls-terminator"], **low)), title)
        raised = impact_of(run_engine(probe_asset(["net:tls-terminator"], data_assets_processed=["secret"],
                                                  **low), data_assets=self.SECRET), title)
        self.assertLess(inject_risks.IMPACT_ORDER.index(declared), inject_risks.IMPACT_ORDER.index(raised))

    def test_a_rating_the_file_does_not_know_is_an_error(self):
        with self.assertRaises(SystemExit) as raised:
            run_engine(probe_asset([]), raa={"probe": fork_entry(integrity="very-important")})
        self.assertIn("not a known value for probe", str(raised.exception))

    def test_impact_takes_the_raised_rank_from_the_local_copy(self):
        declared = impact_of(run_engine(self.low_asset()), self.TITLE)
        raised = impact_of(run_engine(self.low_asset(data_assets_processed=["secret"]),
                                      data_assets=self.SECRET), self.TITLE)
        self.assertLess(inject_risks.IMPACT_ORDER.index(declared), inject_risks.IMPACT_ORDER.index(raised))

    def test_impact_takes_the_ratings_from_the_fork_output(self):
        declared = impact_of(run_engine(self.low_asset()), self.TITLE)
        raised = impact_of(run_engine(self.low_asset(), raa={"probe": fork_entry(
            confidentiality="strictly-confidential", integrity="mission-critical")}), self.TITLE)
        self.assertLess(inject_risks.IMPACT_ORDER.index(declared), inject_risks.IMPACT_ORDER.index(raised))


class BuiltInExemptionsAndExposure(unittest.TestCase):
    """Gates that mirror the fork: the waiver against unguarded-access-from-internet, and the
    assets that receive internet traffic."""

    ADMIN_TITLE = "Policy Exception: Direct Admin Access"
    NIDS_TITLE = "Network Intrusion Detection and Traffic Anomaly Blind Spot"
    CONTAINMENT_TITLE = "Undocumented Incident Containment Disposition"

    @staticmethod
    def browser(target, **link):
        return probe_asset([], id="browser", internet=True, out_of_scope=True, technology="browser",
                           communication_links={"a": {"target": target, "usage": "business", **link}})

    def test_the_waiver_fires_where_the_built_in_exempts_the_technology(self):
        tags = ["exception:direct-admin-access"]
        https = self.browser("probe", protocol="https")
        self.assertIn(self.ADMIN_TITLE, run_engine(probe_asset(tags, technology="web-server"), https),
                      "a web server on HTTPS that is not custom-developed: the built-in exempts it")
        self.assertNotIn(self.ADMIN_TITLE,
                         run_engine(probe_asset(tags, technology="web-server", custom_developed_parts=True), https),
                         "custom-developed: the built-in covers it")
        self.assertIn(self.ADMIN_TITLE, run_engine(probe_asset(tags, technology="load-balancer"), https),
                      "the built-in skips every load balancer")
        monitor = probe_asset([], id="monitor", internet=True, out_of_scope=True, technology="monitoring",
                              communication_links={"a": {"target": "probe", "protocol": "ssh"}})
        self.assertIn(self.ADMIN_TITLE, run_engine(probe_asset(tags, technology="database"), monitor),
                      "the built-in skips a monitoring caller")

    @unittest.skipUnless(os.path.isfile(FORK_TECHNOLOGIES), "the Threagile fork is not checked out")
    def test_the_exemption_sets_match_the_fork_catalog(self):
        with open(FORK_TECHNOLOGIES, encoding="utf-8") as f:
            catalog = yaml.safe_load(f)
        for attribute, technologies in (
                ("load-balancer", inject_risks.LOAD_BALANCER_TECHNOLOGIES),
                ("monitoring", inject_risks.MONITORING_TECHNOLOGIES),
                ("http_internet_access_ok", inject_risks.HTTP_INTERNET_ACCESS_OK_TECHNOLOGIES),
                ("ftp_internet_access_ok", inject_risks.FTP_INTERNET_ACCESS_OK_TECHNOLOGIES)):
            marked = {name for name, entry in catalog.items() if (entry.get("attributes") or {}).get(attribute)}
            self.assertEqual(technologies, marked, attribute)

    def test_an_internet_asset_behind_an_edge_keeps_its_findings(self):
        def findings(app_internet):
            return run_engine(
                self.browser("waf"),
                probe_asset([], id="waf", internet=True, technology="waf",
                            communication_links={"a": {"target": "app", "usage": "business"}}),
                probe_asset([], id="app", internet=app_internet))
        for app_internet in (False, True):
            result = findings(app_internet)
            for title in (self.NIDS_TITLE, self.CONTAINMENT_TITLE):
                self.assertTrue(any(name.endswith(" at Asset app") for name in result.get(title, {})),
                                f"{title}, internet={app_internet}")

    def test_a_public_endpoint_needs_a_containment_disposition(self):
        result = run_engine(self.browser("probe"), probe_asset([], internet=True))
        self.assertIn(self.CONTAINMENT_TITLE, result)
        self.assertNotIn(self.CONTAINMENT_TITLE, run_engine(probe_asset([], internet=True)),
                         "an internet asset with no outside caller carries outbound traffic only")

    def test_search_index_stays_on_the_caller_of_an_out_of_scope_engine(self):
        title = "Search Index Abuse and Data Exposure"
        def result(out_of_scope):
            return run_engine(
                probe_asset(["feature:search-index"], communication_links={"a": {"target": "engine"}}),
                probe_asset([], id="engine", technology="search-engine", out_of_scope=out_of_scope))
        self.assertTrue(any(name.endswith(" at Asset probe") for name in result(True)[title]))
        self.assertTrue(all(name.endswith(" at Asset engine") for name in result(False)[title]))

if __name__ == "__main__":
    unittest.main()
