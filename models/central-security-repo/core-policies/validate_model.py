#!/usr/bin/env python3
"""Validates every modular app folder under models/modular-apps-repo/, independent of any CI
workflow's matrix, so an app is checked as soon as its folder exists rather than once someone adds
it to a workflow.

Checks per app folder:
  1. Exactly the 8 canonical fragment filenames exist, with no stray or misnamed file.
  2. Every technical asset's communication_link target resolves to a real technical asset id.
  3. Every trust boundary's technical_assets_inside and trust_boundaries_nested references
     resolve, every in-scope, non-external technical asset sits in exactly one boundary, and no
     boundary has more than one parent. Several root boundaries are legitimate (such as a
     CSP-managed identity tenant outside the app's subscription), so the root count is not
     checked.
  4. Every shared_runtime's technical_assets_running reference resolves to a real technical
     asset id.
  5. tags_available matches the tags actually used, in both directions.
  6. No technical asset and data asset share a title, since the diagrams key their colors by title
     (generate_report.py only warns about this).
  7. No two communication_links share a (source, target) pair, since the diagram filter bar cannot
     tell them apart.
  8. Every tag used is in 03-tags-lib.yml. A tag outside the library does nothing, since no rule
     reads it, so a retired or misspelled tag fails here.
  9. No technical asset sets a retired field, such as internet_reachable. The fork rejects it
     as well, and this check reports it before the pipeline runs.

It also warns, without failing, about a security_design row with an unknown focus area or status, a
missing name, description, or implementation, a requirement ID that matches no requirement
section in the model, or a citation of a section marked not applicable. Requirement sections that
no row cites are not warned about, since a model in progress has many, and the report lists them
per focus area.

Usage:
  python validate_model.py                  # validate every app folder
  python validate_model.py confluence        # validate just one app
  python validate_model.py confluence llm-chat

Exit code is 0 only if every checked app passes every check."""

import glob
import os
import sys

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
APPS_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", "modular-apps-repo"))
LIBRARIES_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "libraries"))
DESIGN_STATUSES = {"implemented", "inherited", "partial", "planned"}
FEATURE_PREFIX = "Feature: "
ANSWER_REQUIRED = "[ANSWER REQUIRED]"

CANONICAL_FRAGMENTS = [
    "01-metadata.yml",
    "02-abuse-and-reqs.yml",
    "03-tags.yml",
    "04-data-assets.yml",
    "05-tech-assets.yml",
    "06-boundaries.yml",
    "07-shared-runtimes.yml",
    "08-risk-tracking.yml",
]


def deep_merge(a: dict, b: dict) -> dict:
    """The same semantics as the workflows' `yq eval-all '. as $item ireduce ({}; . * $item)'`:
    later fragments' scalars and lists win, and dicts merge recursively. Fragments own disjoint
    top-level keys, so in practice this is a union."""
    for k, v in b.items():
        if k in a and isinstance(a[k], dict) and isinstance(v, dict):
            deep_merge(a[k], v)
        else:
            a[k] = v
    return a


def library_tags() -> set:
    """Every tag that 03-tags-lib.yml documents."""
    with open(os.path.join(LIBRARIES_DIR, "03-tags-lib.yml"), encoding="utf-8") as f:
        return set(yaml.safe_load(f)["tags_available"])


def design_library() -> tuple:
    """(focus area names, {design element name: description}) from 01-metadata-lib.yml."""
    with open(os.path.join(LIBRARIES_DIR, "01-metadata-lib.yml"), encoding="utf-8") as f:
        categories = (yaml.safe_load(f) or {}).get("categories") or []
    elements = {e["name"]: " ".join(str(e["description"]).split())
                for c in categories for e in c.get("design_elements") or []}
    return {c["name"] for c in categories}, elements


def checklist_library() -> list:
    """The feature checklist in 01-metadata-lib.yml, as one dict per item. gated_by names the
    yes-or-no item that, when answered No, answers this one. Each option is
    {"option", "tags", "asset_fields"}, where asset_fields lists the field values that some asset
    must hold when the option is selected."""
    with open(os.path.join(LIBRARIES_DIR, "01-metadata-lib.yml"), encoding="utf-8") as f:
        categories = (yaml.safe_load(f) or {}).get("categories") or []
    items = []
    for category in categories:
        for item in category.get("features") or []:
            options = [o if isinstance(o, dict) else {"option": o} for o in item.get("options") or []]
            items.append({"feature": item["feature"], "gated_by": item.get("gated_by"), "options": [
                {"option": o["option"], "tags": list(o.get("tags") or []),
                 "asset_fields": list(o.get("asset_fields") or [])} for o in options]})
    return items


def asset_matches(asset: dict, field: str, value) -> bool:
    if field == "technology":
        # The fork reads both fields and uses every technology they name.
        return value == asset.get("technology") or value in (asset.get("technologies") or [])
    return (asset.get(field) or False) == value


def checklist_warnings(model: dict, items: list = None) -> list:
    """Compares the feature checklist's answers with the model, in both directions.

    A selected option must show in the model: each tag it implies must be on one of the
    application's own parts, and each of its asset_fields must hold on some asset. Conversely, a tag or field value that an option
    implies must not appear in the model while every option that implies it is unselected. A tag
    counts in both directions only on the application's own parts (in-scope assets, with their
    data, links, boundaries, and runtimes), since an outside party's asset says nothing about
    what this application has."""
    items = checklist_library() if items is None else items
    # An unquoted Yes or No is a YAML boolean, so it is read back as the option it names.
    as_text = lambda value: {True: "Yes", False: "No"}.get(value, value) if isinstance(value, bool) else value or ""
    answers = {key[len(FEATURE_PREFIX):].strip(): " ".join(str(as_text(value)).split())
               for key, value in (model.get("questions") or {}).items()
               if str(key).startswith(FEATURE_PREFIX)}
    assets = model.get("technical_assets") or {}
    in_scope = [a for a in assets.values() if not a.get("out_of_scope")]
    # A tag counts when it belongs to the application itself: an in-scope asset, a link that
    # starts or ends on one, the data such an asset or link handles, or a boundary or runtime
    # that holds one.
    in_scope_ids = {a["id"] for a in in_scope if a.get("id")}
    own_links = [link for a in assets.values() for link in (a.get("communication_links") or {}).values()
                 if not a.get("out_of_scope") or link.get("target") in in_scope_ids]
    own_data = {d for node in in_scope + own_links
                for key in ("data_assets_processed", "data_assets_stored", "data_assets_sent", "data_assets_received")
                for d in node.get(key) or []}
    boundaries = {b.get("id"): b for b in (model.get("trust_boundaries") or {}).values()}
    def holds_in_scope(boundary, path=()):
        if in_scope_ids & set(boundary.get("technical_assets_inside") or []):
            return True
        nested = [n for n in boundary.get("trust_boundaries_nested") or [] if n in boundaries and n not in path]
        return any(holds_in_scope(boundaries[n], path + (n,)) for n in nested)
    is_own = {"technical_assets": lambda node: not node.get("out_of_scope"),
              "data_assets": lambda node: bool(node.get("id")) and node["id"] in own_data,
              "trust_boundaries": holds_in_scope,
              "shared_runtimes": lambda node: bool(in_scope_ids & set(node.get("technical_assets_running") or []))}
    own_tags = {tag for link in own_links for tag in link.get("tags") or []}
    for section, own in is_own.items():
        for node in (model.get(section) or {}).values():
            if own(node):
                own_tags.update(node.get("tags") or [])

    where = "01-metadata.yml: checklist item"
    warnings = []
    selected_tags, selected_fields, implied_tags, implied_fields = set(), set(), {}, {}
    def chosen_options(feature):
        return {c.strip().lower() for c in
                answers[feature].lower().replace(ANSWER_REQUIRED.lower(), "").split(",")} - {""}

    for item in items:
        feature, gate = item["feature"], item.get("gated_by")
        # A gate answered No answers the item with nothing selected, so the item may be left out.
        gate_closed = gate in answers and chosen_options(gate) == {"no"}
        if feature not in answers and not gate_closed:
            warnings.append(f"{where} '{feature}' is not answered")
            continue
        chosen = chosen_options(feature) if feature in answers else set()
        if gate_closed and chosen - {"none", "no"}:
            warnings.append(f"{where} '{feature}' has selections, but '{gate}' is answered No")
        for option in item["options"]:
            fields = [(f, v) for predicate in option["asset_fields"] for f, v in predicate.items()]
            if option["option"].lower() in chosen:
                selected_tags.update(option["tags"])
                selected_fields.update(fields)
                for tag in option["tags"]:
                    if tag not in own_tags:
                        warnings.append(f"{where} '{feature}' selects '{option['option']}', but nothing "
                                        f"of the application's own carries the tag {tag}")
                for field, value in fields:
                    if not any(asset_matches(a, field, value) for a in assets.values()):
                        warnings.append(f"{where} '{feature}' selects '{option['option']}', but no "
                                        f"asset has {field}: {str(value).lower() if isinstance(value, bool) else value}")
            else:
                for tag in option["tags"]:
                    implied_tags.setdefault(tag, []).append(f"'{option['option']}' under '{feature}'")
                for pair in fields:
                    implied_fields.setdefault(pair, []).append(f"'{option['option']}' under '{feature}'")
    for tag, sources in sorted(implied_tags.items()):
        if tag in own_tags and tag not in selected_tags:
            warnings.append(f"the model carries the tag {tag}, but the checklist does not select "
                            f"{' or '.join(sources)}")
    for (field, value), sources in sorted(implied_fields.items(), key=str):
        if (field, value) not in selected_fields and any(asset_matches(a, field, value) for a in in_scope):
            shown = str(value).lower() if isinstance(value, bool) else value
            warnings.append(f"an in-scope asset has {field}: {shown}, but the checklist does not select "
                            f"{' or '.join(sources)}")
    return warnings


def inert_tag_warnings(model: dict, groups: list = None) -> list:
    """Tags that raise a finding only on a technical asset, placed where no rule reads them.

    The custom engine reads a tag from an in-scope technical asset and nowhere else. A tag on a
    data asset, link, boundary, or runtime is reported when one of the findings it raises has no
    tag of its own on an in-scope asset, since the finding the author expects is then never
    raised."""
    if groups is None:
        import inject_risks
        groups = inject_risks.finding_tag_groups()
    assets = (model.get("technical_assets") or {}).values()
    on_assets = {tag for a in assets if not a.get("out_of_scope") for tag in a.get("tags") or []}
    placed = {}
    for section, kind in (("data_assets", "data asset"), ("trust_boundaries", "trust boundary"),
                          ("shared_runtimes", "shared runtime")):
        for title, node in (model.get(section) or {}).items():
            for tag in node.get("tags") or []:
                placed.setdefault(tag, f"{kind} '{title}'")
    for asset in assets:
        for title, link in (asset.get("communication_links") or {}).items():
            for tag in link.get("tags") or []:
                placed.setdefault(tag, f"link '{title}'")
    warnings = []
    for tag, where in sorted(placed.items()):
        raising = [group for group in groups if tag in group]
        if any(not group & on_assets for group in raising):
            warnings.append(f"the tag {tag} sits on {where}, but it raises a finding only on an in-scope "
                            f"technical asset, and none carries it. Place it on the asset that the "
                            f"finding concerns as well")
    return warnings


def control_ids(title: str) -> list:
    """The control IDs a requirement section's title is keyed on, as generate_report.py reads them:
    'CP-9 / AC-5: Backups' gives ['CP-9', 'AC-5']."""
    return [part.strip() for part in str(title).split(":", 1)[0].split("/") if part.strip()]


def security_design_warnings(model: dict, areas: set, elements: dict = None) -> list:
    """Problems in the security_design rows of 02-abuse-and-reqs.yml. elements maps each library
    design element's name to its description, which a row of that name keeps word for word, so the
    shared vocabulary reads the same in every application."""
    requirements = model.get("security_requirements") or {}
    known = {i for title in requirements for i in control_ids(title)}
    ruled_out = {i for title, text in requirements.items()
                 if str(text or "").strip().lower().startswith("not applicable")
                 for i in control_ids(title)}
    design = model.get("security_design") or {}
    if not isinstance(design, dict):
        return ["02-abuse-and-reqs.yml: security_design must map each focus area to a list of rows"]
    warnings = []
    for area, rows in design.items():
        if area not in areas:
            warnings.append(f"02-abuse-and-reqs.yml: security_design focus area '{area}' is not one of: "
                            f"{', '.join(sorted(areas))}")
        for row in rows or []:
            name = (row or {}).get("name") or "(unnamed)"
            where = f"02-abuse-and-reqs.yml: security_design '{area}' row '{name}'"
            if not (row or {}).get("name"):
                warnings.append(f"{where} has no name")
            description = " ".join(str((row or {}).get("description") or "").split())
            if not description:
                warnings.append(f"{where} has no description")
            elif (row or {}).get("name") in (elements or {}) and description != elements[row["name"]]:
                warnings.append(f"{where} changes the library element's description. Keep it as it is, "
                                f"and put this application's specifics in the implementation")
            if not str((row or {}).get("implementation") or "").strip():
                warnings.append(f"{where} has no implementation")
            status = str((row or {}).get("status") or "").strip().lower()
            if status not in DESIGN_STATUSES:
                warnings.append(f"{where} has status '{status}', not one of: {', '.join(sorted(DESIGN_STATUSES))}")
            for rid in (row or {}).get("requirements") or []:
                rid = str(rid).strip()
                if rid not in known:
                    warnings.append(f"{where} cites '{rid}', which matches no requirement section in the model")
                elif rid in ruled_out:
                    warnings.append(f"{where} cites '{rid}', which is marked not applicable")
    return warnings


# Fields this framework has retired, each with what replaced it.
RETIRED_ASSET_FIELDS = {
    "internet_reachable": "the engine derives which assets internet traffic reaches from the links",
}


def retired_field_errors(technical_assets: dict) -> list:
    """An error for each technical asset that sets a retired field."""
    errors = []
    for title, node in technical_assets.items():
        if not isinstance(node, dict):
            continue
        for field, reason in RETIRED_ASSET_FIELDS.items():
            if field in node:
                errors.append(f"05-tech-assets.yml: '{title}' sets {field}, which is retired "
                              f"({reason}). Remove the field.")
    return sorted(errors)


NODE_SECTIONS = {"technical_assets": "05-tech-assets.yml", "data_assets": "04-data-assets.yml",
                 "trust_boundaries": "06-boundaries.yml", "shared_runtimes": "07-shared-runtimes.yml"}
MAPPING_SECTIONS = {"questions": "01-metadata.yml", "abuse_cases": "02-abuse-and-reqs.yml",
                    "security_requirements": "02-abuse-and-reqs.yml", "risk_tracking": "08-risk-tracking.yml"}
LIST_FIELDS = ("tags", "technologies", "data_assets_processed", "data_assets_stored", "data_assets_sent",
               "data_assets_received", "technical_assets_inside", "trust_boundaries_nested",
               "technical_assets_running")


def id_case_errors(model: dict) -> list:
    """An error for each pair of ids in one section that differ only by case. The fork's script
    rules look an id up without regard to case, so such a pair can resolve to the wrong entry."""
    errors = []
    for section, filename in NODE_SECTIONS.items():
        by_lower = {}
        for node in (model.get(section) or {}).values():
            if isinstance(node, dict) and isinstance(node.get("id"), str):
                by_lower.setdefault(node["id"].lower(), set()).add(node["id"])
        for ids in by_lower.values():
            if len(ids) > 1:
                errors.append(f"{filename}: the ids {sorted(ids)} differ only by case. Rename one.")
    return sorted(errors)


def shape_errors(model: dict) -> list:
    """Entries whose YAML shape the later checks cannot read, such as an asset with nothing under
    its name or a tag list written as one string. Each is reported by file and entry, since the
    checks that follow assume these shapes and would otherwise stop with a traceback."""
    errors = []

    def check_lists(where, node):
        for field in LIST_FIELDS:
            value = node.get(field)
            if value is not None and not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
                errors.append(f"{where} has a '{field}' that is not a list of names")

    for section, fname in NODE_SECTIONS.items():
        nodes = model.get(section)
        if nodes is None:
            continue
        if not isinstance(nodes, dict):
            errors.append(f"{fname}: '{section}' must map each entry's title to its fields")
            continue
        seen = {}
        for title, node in nodes.items():
            where = f"{fname}: {section}.'{title}'"
            if not isinstance(node, dict):
                errors.append(f"{where} has no fields under it")
                continue
            check_lists(where, node)
            if node.get("id") is not None and not isinstance(node["id"], str):
                errors.append(f"{where} has an 'id' that is not a single name")
            elif node.get("id") is not None:
                if node["id"] in seen:
                    errors.append(f"{where} repeats the id '{node['id']}' of '{seen[node['id']]}'")
                seen.setdefault(node["id"], title)
            links = node.get("communication_links")
            if links is not None and not isinstance(links, dict):
                errors.append(f"{where} has 'communication_links' that do not map each link's title to its fields")
                continue
            for link_title, link in (links or {}).items():
                if not isinstance(link, dict):
                    errors.append(f"{where} has a link '{link_title}' with no fields under it")
                    continue
                check_lists(f"{where}, link '{link_title}'", link)
                if link.get("target") is not None and not isinstance(link["target"], str):
                    errors.append(f"{where} has a link '{link_title}' whose 'target' is not a single id")
    for section, fname in MAPPING_SECTIONS.items():
        if model.get(section) is not None and not isinstance(model[section], dict):
            errors.append(f"{fname}: '{section}' must map each entry's title to its content")
    design = model.get("security_design")
    if isinstance(design, dict):
        for area, rows in design.items():
            if rows is not None and not (isinstance(rows, list) and all(isinstance(r, dict) for r in rows)):
                errors.append(f"02-abuse-and-reqs.yml: security_design.'{area}' must be a list of rows, each "
                              f"with its own fields")
            elif any(not isinstance(row.get("requirements") or [], list) for row in rows or []):
                errors.append(f"02-abuse-and-reqs.yml: security_design.'{area}' has a row whose "
                              f"'requirements' is not a list of control IDs")
            elif any(not isinstance(row.get("name") or "", str) for row in rows or []):
                errors.append(f"02-abuse-and-reqs.yml: security_design.'{area}' has a row whose "
                              f"'name' is not text (quote it if it is a number)")
    tags = model.get("tags_available")
    if tags is not None and not (isinstance(tags, list) and all(isinstance(tag, str) for tag in tags)):
        errors.append("03-tags.yml: 'tags_available' must be a list of tag names")
    return errors


def validate_app(app_dir: str) -> tuple:
    """Returns (errors, warnings) as lists of human-readable strings. The app passes when errors is
    empty."""
    app = os.path.basename(app_dir)
    errors = []

    # 1. Exactly the canonical fragment filenames, no more and no fewer.
    actual = sorted(os.path.basename(f) for f in glob.glob(os.path.join(app_dir, "*.yml")))
    expected = sorted(CANONICAL_FRAGMENTS)
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        if missing:
            errors.append(f"missing fragment file(s): {missing}")
        if extra:
            errors.append(f"unexpected file(s) present (never read by the real merge -- "
                           f"either belongs here as one of the 8 canonical names, or shouldn't "
                           f"be in this folder at all): {extra}")
        # Without every canonical file, the merge is unsafe, so this app stops here rather than
        # validating half a model.
        if missing:
            return errors, []

    model = {}
    for fname in CANONICAL_FRAGMENTS:
        fpath = os.path.join(app_dir, fname)
        if not os.path.exists(fpath):
            continue
        with open(fpath, encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f) or {}
            except yaml.YAMLError as e:
                errors.append(f"{fname}: does not parse as YAML: {e}")
                return errors, []
        if not isinstance(data, dict):
            errors.append(f"{fname}: must hold top-level keys, not a list or a single value")
            return errors, []
        deep_merge(model, data)

    errors.extend(shape_errors(model))
    if errors:
        return errors, []

    technical_assets = model.get("technical_assets") or {}
    data_assets = model.get("data_assets") or {}
    trust_boundaries = model.get("trust_boundaries") or {}
    shared_runtimes = model.get("shared_runtimes") or {}

    assets_by_id = {}
    for title, node in technical_assets.items():
        if not isinstance(node, dict) or "id" not in node:
            errors.append(f"technical_assets.'{title}' has no 'id' field")
            continue
        assets_by_id[node["id"]] = title

    # 2. communication_link targets resolve.
    for title, node in technical_assets.items():
        for link_name, link in (node.get("communication_links") or {}).items():
            target = link.get("target")
            if target not in assets_by_id:
                errors.append(f"05-tech-assets.yml: '{title}' communication_link "
                               f"'{link_name}' targets undefined asset id '{target}'")

    # 3. trust_boundaries: references resolve, placement is exactly-once,
    # exactly one root.
    boundary_ids = set()
    for title, node in trust_boundaries.items():
        if not isinstance(node, dict) or "id" not in node:
            errors.append(f"trust_boundaries.'{title}' has no 'id' field")
            continue
        boundary_ids.add(node["id"])

    nested_by = {}
    placed = {}
    for title, node in trust_boundaries.items():
        for aid in (node.get("technical_assets_inside") or []):
            if aid.startswith("<") and aid.endswith(">"):
                continue  # explicit fill-in-the-blank placeholder, not a real ref
            if aid not in assets_by_id:
                errors.append(f"06-boundaries.yml: '{title}' technical_assets_inside "
                               f"references undefined asset id '{aid}'")
            placed.setdefault(aid, []).append(title)
        for bid in (node.get("trust_boundaries_nested") or []):
            if bid not in boundary_ids:
                errors.append(f"06-boundaries.yml: '{title}' trust_boundaries_nested "
                               f"references undefined boundary id '{bid}'")
            nested_by.setdefault(bid, []).append(title)

    for aid, titles in placed.items():
        if len(titles) > 1:
            errors.append(f"06-boundaries.yml: asset id '{aid}' placed in more than one "
                           f"boundary: {titles}")

    for bid, parents in nested_by.items():
        if len(parents) > 1:
            errors.append(f"06-boundaries.yml: boundary id '{bid}' nested under more than "
                           f"one parent boundary: {parents}")

    non_external_ids = {
        node["id"] for node in technical_assets.values()
        if isinstance(node, dict) and node.get("type") != "external-entity"
        and not node.get("out_of_scope") and "id" in node
    }
    unplaced = non_external_ids - set(placed.keys())
    if unplaced:
        errors.append(f"06-boundaries.yml: asset id(s) never placed in any boundary: "
                       f"{sorted(unplaced)}")

    # 4. shared_runtimes references resolve.
    for title, node in shared_runtimes.items():
        for aid in (node.get("technical_assets_running") or []):
            if aid not in assets_by_id:
                errors.append(f"07-shared-runtimes.yml: '{title}' technical_assets_running "
                               f"references undefined asset id '{aid}'")

    # 5. tags_available reconciles exactly against tags actually used.
    declared = set(model.get("tags_available") or [])
    used = set()

    def collect_tags(node):
        if isinstance(node, dict):
            for t in (node.get("tags") or []):
                used.add(t)

    for node in technical_assets.values():
        collect_tags(node)
        for link in (node.get("communication_links") or {}).values():
            collect_tags(link)
    for node in trust_boundaries.values():
        collect_tags(node)
    for node in shared_runtimes.values():
        collect_tags(node)
    for node in data_assets.values():
        collect_tags(node)

    used_not_declared = sorted(used - declared)
    declared_not_used = sorted(declared - used)
    if used_not_declared:
        errors.append(f"03-tags.yml: tag(s) used but not declared in tags_available: "
                       f"{used_not_declared}")
    if declared_not_used:
        errors.append(f"03-tags.yml: tag(s) declared in tags_available but never used: "
                       f"{declared_not_used}")

    # 6. No title shared by a technical asset and a data asset, since the diagrams key their colors
    # by title (see generate_report.py's confidentiality_by_label).
    shared_titles = set(technical_assets) & set(data_assets)
    if shared_titles:
        errors.append(f"technical_assets and data_assets share title(s), which the report "
                       f"generator's confidentiality shading can't tell apart: "
                       f"{sorted(shared_titles)}")

    # 7. No duplicate (source, target) link pairs, since the diagram filter bar cannot tell them
    # apart.
    seen_pairs = {}
    for title, node in technical_assets.items():
        for link_name, link in (node.get("communication_links") or {}).items():
            target = link.get("target")
            if target not in assets_by_id:
                continue
            pair = (title, assets_by_id[target])
            seen_pairs.setdefault(pair, []).append(link_name)
    for (source, target), names in seen_pairs.items():
        if len(names) > 1:
            errors.append(f"05-tech-assets.yml: '{source}' has {len(names)} separate "
                           f"communication_links to '{target}' ({', '.join(names)}) -- the "
                           f"filter-links bar can't tell them apart")

    # 8. Every tag used is in the tag library.
    unknown = sorted(used - library_tags())
    if unknown:
        errors.append(f"tag(s) not in 03-tags-lib.yml, so no rule or report reads them: {unknown}. Remove "
                      f"each one, or add it to the library if it is new. A control that is in place is "
                      f"recorded in risk_tracking, not as a tag.")

    areas, elements = design_library()
    errors.extend(retired_field_errors(technical_assets))
    errors.extend(id_case_errors(model))
    return errors, (security_design_warnings(model, areas, elements) + checklist_warnings(model)
                    + inert_tag_warnings(model))


def main():
    requested = sys.argv[1:]
    if requested:
        app_dirs = [os.path.join(APPS_ROOT, name) for name in requested]
    else:
        app_dirs = sorted(
            d for d in glob.glob(os.path.join(APPS_ROOT, "*"))
            if os.path.isdir(d)
        )

    if not app_dirs:
        print(f"No app folders found under {APPS_ROOT}")
        sys.exit(1)

    overall_ok = True
    for app_dir in app_dirs:
        app = os.path.basename(app_dir)
        if not os.path.isdir(app_dir):
            print(f"FAIL {app}: not a directory ({app_dir})")
            overall_ok = False
            continue
        errors, warnings = validate_app(app_dir)
        if errors:
            overall_ok = False
            print(f"FAIL {app}:")
            for e in errors:
                print(f"  - {e}")
        else:
            print(f"OK   {app}")
        for w in warnings:
            print(f"  warning: {w}")

    sys.exit(0 if overall_ok else 1)


if __name__ == "__main__":
    main()
