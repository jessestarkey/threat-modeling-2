"""Builds docs/rule-reference.md, the full text of every risk rule, from the rules' own sources.

The text comes from three places: library 09 for the custom rules, library 10 and the fork's Go
source for the built-in rules (library 10 holds their report text, and the Go source holds their
action, mitigation, STRIDE, and CWE), and the fork's script files for the script rules. The fork
is a separate repository, so its path is an argument, which defaults to a sibling checkout named
threagile.

Usage:
    python build_rule_reference.py [--fork PATH] [--check]

With --check, the script writes nothing and exits with status 1 when docs/rule-reference.md does
not match what it would generate.
"""

import argparse
import ast
import glob
import os
import re
import sys
import textwrap

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate_report as gr  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
LIBRARIES = os.path.join(REPO_ROOT, "models", "central-security-repo", "libraries")
OUTPUT = os.path.join(REPO_ROOT, "docs", "rule-reference.md")
DEFAULT_FORK = os.path.join(os.path.dirname(REPO_ROOT), "threagile")
WIDTH = 100

LAYER_LABELS = {"builtin": "Built-in rule", "script": "Script rule", "custom": "Custom rule"}
GO_STRIDE = {
    "Spoofing": "spoofing",
    "Tampering": "tampering",
    "Repudiation": "repudiation",
    "InformationDisclosure": "information-disclosure",
    "DenialOfService": "denial-of-service",
    "ElevationOfPrivilege": "elevation-of-privilege",
}

INTRO = """\
# Rule Reference

This document gives the full text of every risk rule this framework can raise: what the rule
detects, how it is scored, and how to fix what it finds. It is the reference behind each finding in
a report, which shows only the description, impact, mitigation, and references. The companion
Threat Catalog (threat-catalog.md) lists the same rules with their starting ratings and the
evidence behind them, while the Risk Methodology (risk-methodology.md) defines how every rating is
adjusted.

The rules are grouped by focus area, in the report's order, and sorted by title within each area.
Each entry opens with the rule's ID, its layer, its STRIDE category, and its CWE.

This document is generated from the rules' own sources (libraries 09 and 10, and the fork's Go and
script rules) by `core-policies/build_rule_reference.py`, so it is never edited by hand. After a
change to any rule's text, rerun the script, and `test_rule_reference.py` fails until the two
match.
"""


def go_string_expr(expr: str) -> str:
    """Joins the Go string literals in a concatenation such as "a " + "b", ignoring identifiers."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"|`([^`]*)`', expr)
    return "".join(ast.literal_eval('"' + q + '"') if q else raw for q, raw in parts)


def go_category_fields(fork: str) -> dict:
    """Returns {category_id: {action, mitigation, stride, cwe}} from the fork's built-in rules."""
    fields = {}
    for path in glob.glob(os.path.join(fork, "pkg", "risks", "builtin", "*_rule.go")):
        src = open(path, encoding="utf-8").read()
        block = re.search(r"&types\.RiskCategory\{\n(.*?)\n\t\}", src, re.S)
        if not block:
            continue
        entries = dict(re.findall(r"^\t\t(\w+):\s*(.*?)(?=,\n\t\t\w+:|,?\s*\Z)", block[1] + "\n",
                                  re.S | re.M))
        cat_id = go_string_expr(entries.get("ID", ""))
        if not cat_id:
            continue
        stride = re.sub(r"^types\.", "", entries.get("STRIDE", "").strip())
        fields[cat_id] = {
            "action": go_string_expr(entries.get("Action", "")),
            "mitigation": go_string_expr(entries.get("Mitigation", "")),
            "stride": GO_STRIDE.get(stride, stride),
            "cwe": entries.get("CWE", "").strip(),
        }
    return fields


def load_rules(fork: str) -> list:
    """Returns one dict per rule, from all three layers."""
    rules = []
    custom = yaml.safe_load(open(os.path.join(LIBRARIES, "09-custom-risks-lib.yml"),
                                 encoding="utf-8"))["custom_risk_definitions"]
    for title, v in custom.items():
        rules.append(dict(v, title=title, layer="custom"))
    builtin = yaml.safe_load(open(os.path.join(LIBRARIES, "10-threagile-builtin-risks-lib.yml"),
                                  encoding="utf-8"))["builtin_risks"]
    go = go_category_fields(fork)
    for cat_id, v in builtin.items():
        rules.append(dict(v, **go.get(cat_id, {}), id=cat_id, layer="builtin"))
    for path in glob.glob(os.path.join(fork, "pkg", "risks", "scripts", "*.yaml")):
        v = yaml.safe_load(open(path, encoding="utf-8"))
        rules.append(dict(v, layer="script"))
    return rules


def para(label: str, text) -> str:
    text = " ".join(str(text).split())
    if " " not in text:
        return f"**{label}.** {text}"  # a lone URL stays on its label's line
    return textwrap.fill(f"**{label}.** {text}", WIDTH, break_long_words=False,
                         break_on_hyphens=False)


def bullet(text: str) -> str:
    return textwrap.fill(" ".join(text.split()), WIDTH, initial_indent="- ",
                         subsequent_indent="  ", break_long_words=False, break_on_hyphens=False)


def render_rule(r: dict) -> str:
    meta = [f"`{r['id']}`", LAYER_LABELS[r["layer"]]]
    if r.get("stride"):
        meta.append(f"STRIDE {str(r['stride']).replace('-', ' ')}")
    if r.get("cwe"):
        meta.append(f"CWE-{r['cwe']}")
    out = [f"### {r['title']}", "", textwrap.fill("*" + ". ".join(meta) + ".*", WIDTH,
                                                  break_long_words=False)]
    for label, key in (("Description", "description"), ("Impact", "impact")):
        if r.get(key):
            out += ["", para(label, r[key])]
    steps = [s.strip() for s in str(r.get("mitigation") or "").splitlines() if s.strip()]
    if r.get("action"):
        out += ["", para("Mitigation", r["action"])]
        if steps:
            out += [""] + [bullet(s) for s in steps]
    elif steps:
        out += ["", "**Mitigation.**", ""] + [bullet(s) for s in steps]
    for label, key in (("Detection logic", "detection_logic"),
                       ("Risk assessment", "risk_assessment"),
                       ("False positives", "false_positives"),
                       ("ASVS", "asvs"),
                       ("AISVS", "aisvs"),
                       ("Cheat sheet", "cheat_sheet"),
                       ("References", "references")):
        if r.get(key):
            out += ["", para(label, r[key])]
    return "\n".join(out)


def build(fork: str) -> str:
    custom_domains = gr.load_custom_risk_domains()
    by_domain = {}
    for r in load_rules(fork):
        by_domain.setdefault(gr.resolve_domain(r["id"], custom_domains), []).append(r)
    order = [d for d in gr.DOMAIN_ORDER if d in by_domain]
    order += sorted(d for d in by_domain if d not in order)
    out = [INTRO, "## Contents", ""]
    for d in order:
        anchor = re.sub(r"[^a-z0-9 -]", "", d.lower()).replace(" ", "-")
        count = len(by_domain[d])
        out.append(f"- [{d}](#{anchor}) ({count} rule{'' if count == 1 else 's'})")
    for d in order:
        out += ["", f"## {d}"]
        for r in sorted(by_domain[d], key=lambda x: x["title"].lower()):
            out += ["", render_rule(r)]
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fork", default=DEFAULT_FORK, help="path to the Threagile fork")
    parser.add_argument("--check", action="store_true", help="fail if the file is out of date")
    args = parser.parse_args()
    text = build(args.fork)
    if args.check:
        current = open(OUTPUT, encoding="utf-8").read() if os.path.exists(OUTPUT) else ""
        if current.replace("\r\n", "\n") != text:
            print(f"{OUTPUT} is out of date. Run build_rule_reference.py to regenerate it.")
            return 1
        return 0
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"Wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
