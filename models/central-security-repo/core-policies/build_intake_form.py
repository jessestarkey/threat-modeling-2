"""Builds docs/intake-form.html, the feature checklist in 01-metadata-lib.yml as a form.

The page is one file with no external resources, so it opens from disk in an environment with no
internet access. It shows each checklist item as a set of choices, reveals a gated item when its
gate is answered Yes, and writes the answers as the `questions:` block of 01-metadata.yml.

Usage:
    python build_intake_form.py [--check]

With --check, the script writes nothing and exits with status 1 when docs/intake-form.html does
not match what it would generate.
"""

import argparse
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LIBRARY = os.path.join(HERE, "..", "libraries", "01-metadata-lib.yml")
TEMPLATE = os.path.join(HERE, "templates", "intake.html")
OUTPUT = os.path.join(REPO_ROOT, "docs", "intake-form.html")
PLACEHOLDER = "/*CHECKLIST_JSON*/"


def checklist() -> list:
    """The focus areas that have checklist items, each as {"name", "items"}."""
    with open(LIBRARY, encoding="utf-8") as f:
        categories = (yaml.safe_load(f) or {}).get("categories") or []
    areas = []
    for category in categories:
        items = []
        for item in category.get("features") or []:
            options = [o if isinstance(o, dict) else {"option": o} for o in item["options"]]
            items.append({
                "feature": item["feature"],
                "select": item.get("select", "multiple"),
                "answered_by": item.get("answered_by"),
                "gated_by": item.get("gated_by"),
                "affects": " ".join(str(item.get("affects") or "").split()),
                "options": [{"name": str(o["option"]), "ask": o.get("ask") or "",
                             "implies": list(o.get("tags") or []) + list(o.get("fields") or [])}
                            for o in options],
            })
        if items:
            areas.append({"name": category["name"], "items": items})
    return areas


def build() -> str:
    with open(TEMPLATE, encoding="utf-8") as f:
        template = f.read().replace("\r\n", "\n")
    # "</" is escaped so that no library text can close the script element.
    data = json.dumps(checklist(), ensure_ascii=False, indent=1).replace("</", "<\\/")
    return template.replace(PLACEHOLDER, data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the file is out of date")
    args = parser.parse_args()
    text = build()
    if args.check:
        current = open(OUTPUT, encoding="utf-8").read() if os.path.exists(OUTPUT) else ""
        if current.replace("\r\n", "\n") != text:
            print(f"{OUTPUT} is out of date. Run build_intake_form.py to regenerate it.")
            return 1
        return 0
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"Wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
