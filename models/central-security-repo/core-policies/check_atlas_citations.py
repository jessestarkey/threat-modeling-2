#!/usr/bin/env python3
"""Checks the MITRE ATLAS citations in the rules and the Threat Catalog against an ATLAS release.

The check reports three things. First, a cited ID that the release no longer defines. Second, a
cited name that differs from the release's name for that ID. Third, when the release is newer than
ATLAS_RELEASE, the techniques it added, so that someone reviews them against the rules.

Usage:
    python check_atlas_citations.py                  # downloads the latest release
    python check_atlas_citations.py --atlas FILE     # reads a release that is already on disk

The script exits 1 when it has anything to report. After a review, update the citations, set
ATLAS_RELEASE to the release reviewed, and update the note in threat-catalog.md to match.
"""
import argparse
import datetime
import os
import re
import sys
import urllib.error
import urllib.request

import yaml

# The ATLAS release the citations were last reviewed against (see threat-catalog.md).
ATLAS_RELEASE = "2026.12"

RELEASE_URL = "https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-{release}.yaml"
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
# The Rule Reference is generated from every rule's text, the fork's rules included, so reading it
# covers the fork without a checkout of it.
SOURCES = (
    os.path.join(REPO_ROOT, "docs", "rule-reference.md"),
    os.path.join(REPO_ROOT, "docs", "threat-catalog.md"),
    os.path.join(REPO_ROOT, "models", "central-security-repo", "libraries",
                 "09-custom-risks-lib.yml"),
)

ID_PATTERN = re.compile(r"AML\.(?:T\d{4}(?:\.\d{3})?|M\d{4}|CS\d{4})")
NAMED_PATTERN = re.compile(r"(AML\.[TM]\d{4}(?:\.\d{3})?),? \(([^)]+)\)")
MONTHS_TO_TRY = 12


def atlas_objects(data):
    """Maps every technique, mitigation, and case-study ID in a release to its object."""
    found = {}

    def walk(node):
        if isinstance(node, dict):
            if ID_PATTERN.fullmatch(str(node.get("id", ""))) and node.get("name"):
                found.setdefault(node["id"], node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    return found


def cited_text(paths=SOURCES):
    """Returns the sources as one string, with line breaks folded so a wrapped citation matches."""
    parts = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            parts.append(handle.read())
    return re.sub(r"\s+", " ", "\n".join(parts))


def name_matches(cited, official):
    # A citation may add context before or after the official name, such as "Direct Prompt
    # Injection" for the sub-technique "Direct", or "Data from AI Services: RAG Databases".
    cited, official = cited.lower(), official.lower()
    return cited.startswith(official) or cited.endswith(official)


def check_citations(text, objects):
    """Returns the cited IDs the release lacks, and the (id, cited, official) name mismatches."""
    missing = sorted(i for i in set(ID_PATTERN.findall(text)) if i not in objects)
    renamed = sorted(
        (i, cited, objects[i]["name"])
        for i, cited in set(NAMED_PATTERN.findall(text))
        if i in objects and not name_matches(cited, objects[i]["name"])
    )
    return missing, renamed


def added_since(objects, older_objects):
    """Returns the (id, name) of each technique that the older release does not define."""
    return sorted(
        (i, o["name"]) for i, o in objects.items()
        if i.startswith("AML.T") and not i.startswith("AML.TA") and i not in older_objects
    )


def fetch(release):
    request = urllib.request.Request(RELEASE_URL.format(release=release),
                                     headers={"User-Agent": "atlas-citation-check"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return yaml.safe_load(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def fetch_latest(today=None):
    """Returns (release, data) for the newest monthly release, walking back from this month."""
    today = today or datetime.date.today()
    year, month = today.year, today.month
    for _ in range(MONTHS_TO_TRY):
        release = f"{year}.{month:02d}"
        data = fetch(release)
        if data is not None:
            return release, data
        year, month = (year, month - 1) if month > 1 else (year - 1, 12)
    sys.exit(f"ERROR: no ATLAS release found in the last {MONTHS_TO_TRY} months")


def report(release, missing, renamed, added):
    lines = [f"ATLAS citations checked against release {release} "
             f"(last reviewed against {ATLAS_RELEASE})."]
    if missing:
        lines += ["", "Cited IDs that this release does not define:"]
        lines += [f"- {i}" for i in missing]
    if renamed:
        lines += ["", "Cited names that differ from this release:"]
        lines += [f"- {i}: cited as \"{cited}\", now \"{official}\""
                  for i, cited, official in renamed]
    if added:
        lines += ["", f"Techniques added since {ATLAS_RELEASE}, to review against the rules:"]
        lines += [f"- {i} {name}" for i, name in added]
    if not (missing or renamed or added):
        lines += ["", "Every citation matches, and the release adds no techniques."]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--atlas", help="path to an ATLAS release file (default: download latest)")
    args = parser.parse_args()

    added = []
    if args.atlas:
        with open(args.atlas, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        release = str(data.get("collection", {}).get("version", "unknown"))
    else:
        release, data = fetch_latest()
    objects = atlas_objects(data)

    if not args.atlas and release != ATLAS_RELEASE:
        reviewed = fetch(ATLAS_RELEASE)
        if reviewed is None:
            sys.exit(f"ERROR: ATLAS release {ATLAS_RELEASE} could not be downloaded")
        added = added_since(objects, atlas_objects(reviewed))

    missing, renamed = check_citations(cited_text(), objects)
    print(report(release, missing, renamed, added))
    sys.exit(1 if missing or renamed or added else 0)


if __name__ == "__main__":
    main()
