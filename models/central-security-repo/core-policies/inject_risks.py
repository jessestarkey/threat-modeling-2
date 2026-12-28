import json
import yaml
import sys
import copy
from pathlib import Path

RISK_DEFS_PATH = Path(__file__).resolve().parent.parent / "libraries" / "09-custom-risks-lib.yml"

# Threagile's severity enum, low to high (see `threagile -explain-types`).
SEVERITY_ORDER = ["low", "medium", "elevated", "high", "critical"]

# Threagile's likelihood and impact enums, low to high. Every custom finding gets its own
# Likelihood, Impact, and Severity for the asset it lands on (see compute_likelihood(),
# compute_impact(), and compute_severity()).
LIKELIHOOD_ORDER = ["unlikely", "possible", "likely", "very-likely"]
IMPACT_ORDER = ["low", "medium", "high", "very-high"]
# Threagile's data breach probability enum. A category may set its own, and "possible" is the
# default.
DATA_BREACH_PROBABILITIES = ("improbable", "possible", "probable")
# Library fields that only this engine reads, so they are left out of the injected model.
ENGINE_ONLY_FIELDS = ("triggers", "data_breach_probability")

# Model-level mission criticality: four values, separate from the five-value integrity and
# availability scale. It gates the incident-response readiness checks and changes no score.
# mission_criticality is the key, while business_criticality, its older name, is still read,
# and its five values map onto the four.
MISSION_CRITICALITY_VALUES = ("administrative", "mission-support", "mission-essential", "mission-critical")
LEGACY_MISSION_CRITICALITY = {
    "archive": "administrative", "operational": "administrative", "important": "mission-support",
    "critical": "mission-essential", "mission-critical": "mission-critical",
}
# The incident-response readiness checks apply to systems the mission cannot do without.
MISSION_ESSENTIAL_OR_ABOVE = {"mission-essential", "mission-critical"}


def is_internet_side_caller(asset: dict) -> bool:
    """An asset on the internet side of the system: internet-facing, and either an external
    entity or out of scope. Mirrors the fork's unguarded-access-from-internet gate, where an
    in-scope internet-facing component (an application gateway, a firewall) calling inward is the
    guarded path rather than internet access."""
    return bool(asset.get('internet')) and (
        bool(asset.get('out_of_scope')) or str(asset.get('type', '')).strip() == 'external-entity')


def mission_criticality(model: dict) -> str:
    """The model's mission criticality on the four-value scale ('' when unset or unknown)."""
    value = str(model.get('mission_criticality') or model.get('business_criticality') or '').strip().lower()
    if value in MISSION_CRITICALITY_VALUES:
        return value
    return LEGACY_MISSION_CRITICALITY.get(value, '')

# Ordinal rank (0-4, low to high) for Threagile's Confidentiality enum
# (public/internal/restricted/confidential/strictly-confidential) and its
# Integrity/Availability enum (archive/operational/important/critical/
# mission-critical) -- differently worded, same 5-level low-to-high shape
# (00-threagile-field-reference.yml), so one table keyed by value string
# covers all three fields on a technical asset.
CIA_RANK = {
    "public": 0, "internal": 1, "restricted": 2, "confidential": 3, "strictly-confidential": 4,
    "archive": 0, "operational": 1, "important": 2, "critical": 3, "mission-critical": 4,
}

# CIA rank (0-4) to the Impact step: the bottom two tiers step down, the middle tier leaves the
# baseline alone, and the top two step up. The step is one level, since the baseline is meant
# to carry most of the signal.
CIA_RANK_TO_DELTA = {0: -1, 1: -1, 2: 0, 3: 1, 4: 1}

# The CIA dimension each STRIDE category threatens, so that a denial-of-service finding steps on
# Availability alone. Elevation of privilege, and anything unmapped, uses the highest of the
# three. Spoofing maps to Integrity, since a spoofing finding breaks the authentication
# decision itself (see docs/risk-methodology.md, "Impact", for this choice and its accepted
# exception for infrastructure impersonation).
STRIDE_TO_CIA_DIMENSION = {
    "information-disclosure": "confidentiality",
    "spoofing": "integrity",
    "tampering": "integrity",
    "repudiation": "integrity",
    "denial-of-service": "availability",
}

# Technology sets for the checks that read the native technology field rather than a tag.
# Canonical names only: Threagile resolves a technology by exact key, so an alias never
# reaches this script.
RAG_PIPELINE_TECHNOLOGIES = {"ai-rag-pipeline"}
AGENT_ORCHESTRATOR_TECHNOLOGIES = {"ai-agent-orchestrator"}
MULTI_AGENT_GATEWAY_TECHNOLOGIES = {"ai-multi-agent-gateway"}
DATASET_STORE_TECHNOLOGIES = {"ai-dataset-store"}
# Search engines and indexes: the asset a search-index finding belongs to.
SEARCH_TECHNOLOGIES = {"search-engine", "search-index"}
# Network edge devices, preferred as the holder of findings about a whole self-managed network.
NETWORK_EDGE_TECHNOLOGIES = {"gateway", "load-balancer", "reverse-proxy", "waf", "network-encryptor", "ids", "ips"}
# Assets whose content reaches an agent's model as context: retrieved documents, tool results,
# other agents' messages. A link to one of these is what makes an agent an indirect-injection target.
CONTENT_SOURCE_TECHNOLOGIES = {"ai-vector-store", "ai-rag-pipeline", "ai-feature-store",
                               "ai-tool-server", "ai-multi-agent-gateway"}
# Model and operational infrastructure. A call to one of these is not a tool action, so it is not
# a channel that an agent can be steered into sending data through.
AGENT_INFRASTRUCTURE_TECHNOLOGIES = {"ai-llm-endpoint", "ai-model-serving", "ai-gateway", "ai-guardrails",
                                     "ai-observability-stack", "monitoring"}
TOOL_SERVER_TECHNOLOGIES = {"ai-tool-server"}
# Confidential or strictly-confidential, on CIA_RANK.
SENSITIVE_CONFIDENTIALITY_RANK = 3
# Technologies the fork marks frontend_related (pkg/types/technologies.yaml): web front ends,
# proxies, gateways and client devices. Used to decide whether a caller brings outside requests in.
FRONTEND_TECHNOLOGIES = {
    "air-vehicle", "browser", "client-system", "cms", "desktop", "devops-client", "gateway",
    "iot-device", "load-balancer", "mobile-app", "reverse-proxy", "waf", "web-application",
}


# Technologies the fork marks open_path_forwarding (pkg/types/technologies.yaml): the assets
# that pass an internet request on to what sits behind them.
OPEN_PATH_FORWARDING_TECHNOLOGIES = {
    "ai-gateway", "ai-guardrails", "gateway", "ips", "load-balancer", "private-endpoint",
    "reverse-proxy", "service-mesh", "waf",
}


def asset_technologies(asset_data: dict) -> set:
    """Every technology an asset declares: the single `technology` field and the fork's
    `technologies` list."""
    technologies = set()
    if asset_data.get("technology"):
        technologies.add(str(asset_data["technology"]).strip())
    for technology in asset_data.get("technologies") or []:
        technologies.add(str(technology).strip())
    return technologies

# Severity is the product of Fibonacci-spaced weights for Likelihood and Impact, bucketed by
# threshold: 1 Low, 2-3 Medium, 4-6 Elevated, 9-15 High, and 25 Critical. This matches the fork's
# CalculateSeverity() (pkg/types/model.go), and docs/risk-methodology.md, "Severity", gives the
# reasons for the weights and their validation.
WEIGHT = [1, 2, 3, 5]

SEVERITY_THRESHOLDS = [
    (1, "low"),
    (3, "medium"),
    (6, "elevated"),
    (15, "high"),
]  # anything above the last threshold is "critical"


def _asset_cia_ranks(asset_data: dict) -> tuple:
    """(confidentiality_rank, integrity_rank, availability_rank), each 0-4
    per CIA_RANK, for one technical asset."""
    return (
        CIA_RANK.get(str(asset_data.get("confidentiality", "")).strip(), 0),
        CIA_RANK.get(str(asset_data.get("integrity", "")).strip(), 0),
        CIA_RANK.get(str(asset_data.get("availability", "")).strip(), 0),
    )


def raised_cia_ranks(model: dict) -> dict:
    """{technical_asset_id: (confidentiality, integrity, availability) ranks}, as the fork's
    parser sets them: each rank is raised to the highest among the data that the asset stores,
    processes, or carries over its own links, so an asset is never rated below its data."""
    data_ranks = {str(d["id"]): _asset_cia_ranks(d) for d in (model.get("data_assets") or {}).values()
                  if isinstance(d, dict) and d.get("id")}
    raised = {}
    for asset in (model.get("technical_assets") or {}).values():
        if not isinstance(asset, dict) or not asset.get("id"):
            continue
        data_ids = set(asset.get("data_assets_stored") or []) | set(asset.get("data_assets_processed") or [])
        for link in (asset.get("communication_links") or {}).values():
            link = link or {}
            data_ids |= set(link.get("data_assets_sent") or []) | set(link.get("data_assets_received") or [])
        ranks = [_asset_cia_ranks(asset)] + [data_ranks[str(d)] for d in data_ids if str(d) in data_ranks]
        raised[str(asset["id"])] = tuple(max(r[n] for r in ranks) for n in range(3))
    return raised


def _clamp(idx: int) -> int:
    return max(0, min(idx, 3))


# Threagile's RAA (Relative Attacker Attractiveness) formula, as a copy of the fork's
# pkg/model/raa.go. The pipeline passes the fork's own scores (see inject_risks), and this copy
# runs only when no analyze-raa output is given. It differs from the fork on some assets, for
# instance by reading the declared ratings and not the raised ones, so the fork's scores are the
# authority.
CONF_ASSET = [8, 13, 21, 34, 55]
CONF_PROCESSED_OR_STORED = [5, 8, 13, 21, 34]
CONF_TRANSFERRED = [2, 3, 5, 8, 13]
CRIT_ASSET = [5, 8, 13, 21, 34]
CRIT_PROCESSED_OR_STORED = [3, 5, 8, 13, 21]
CRIT_TRANSFERRED = [2, 3, 5, 8, 13]
QTY_FACTOR = {"very-few": 1, "few": 2, "many": 3, "very-many": 5}

# RAA's technology multiplier: a reverse proxy, load balancer, or private endpoint is a conduit
# and scales down, while an identity provider, vault, or container platform scales up regardless
# of its rating.
RAA_TECHNOLOGY_MULTIPLIER = {
    "reverse-proxy": 1 / 5.5, "load-balancer": 1 / 5.5, "private-endpoint": 1 / 5.5,
    "monitoring": 1 / 5,
    "container-platform": 5,
    "vault": 2,
    "build-pipeline": 2, "sourcecode-repository": 2, "artifact-registry": 2,
    "identity-provider": 2.5, "identity-store-ldap": 2.5, "identity-store-database": 2.5,
    "database": 2,
}

# RAA at or above this raises Likelihood one level. It matches the fork's
# RAALikelihoodThreshold (pkg/types/risk_scoring.go). RAA is normalized within each model, so
# the threshold is relative to the model (see docs/risk-methodology.md, "Relative Attacker
# Attractiveness (RAA)").
RAA_LIKELIHOOD_THRESHOLD = 40.0

# RAA below this lowers Likelihood one level. It sits well below the upper threshold, so only a
# clearly low-value asset steps down. It matches the fork's RAALikelihoodLowThreshold.
RAA_LIKELIHOOD_LOW_THRESHOLD = 15.0


def _raa_data_asset_ranks(data_asset: dict) -> tuple:
    return (
        CIA_RANK.get(str(data_asset.get("confidentiality", "")).strip(), 0),
        CIA_RANK.get(str(data_asset.get("integrity", "")).strip(), 0),
        CIA_RANK.get(str(data_asset.get("availability", "")).strip(), 0),
    )


def _raa_raw_attractiveness(asset_data: dict, data_assets_by_id: dict) -> float:
    """An asset's raw attractiveness: its own CIA weights plus a weight for every data asset it
    processes, stores, or transfers (Confidentiality and Integrity scaled by quantity, while
    Availability is not, as in Threagile), scaled by its technology and multi-tenancy."""
    c, i, a = _asset_cia_ranks(asset_data)
    score = CONF_ASSET[c] + CRIT_ASSET[i] + CRIT_ASSET[a]

    for field in ("data_assets_processed", "data_assets_stored"):
        for da_id in (asset_data.get(field) or []):
            da = data_assets_by_id.get(da_id)
            if not da:
                continue
            dc, di, da_a = _raa_data_asset_ranks(da)
            qf = QTY_FACTOR.get(str(da.get("quantity", "")).strip(), 1)
            score += CONF_PROCESSED_OR_STORED[dc] * qf + CRIT_PROCESSED_OR_STORED[di] * qf + CRIT_PROCESSED_OR_STORED[da_a]

    for link in (asset_data.get("communication_links") or {}).values():
        for field in ("data_assets_sent", "data_assets_received"):
            for da_id in (link.get(field) or []):
                da = data_assets_by_id.get(da_id)
                if not da:
                    continue
                dc, di, da_a = _raa_data_asset_ranks(da)
                qf = QTY_FACTOR.get(str(da.get("quantity", "")).strip(), 1)
                score += CONF_TRANSFERRED[dc] * qf + CRIT_TRANSFERRED[di] * qf + CRIT_TRANSFERRED[da_a]

    # The table is in the fork's order of precedence, and the first technology it names wins.
    technologies = asset_technologies(asset_data)
    multiplier = next((m for name, m in RAA_TECHNOLOGY_MULTIPLIER.items() if name in technologies), None)
    if multiplier is not None:
        score *= multiplier
    elif asset_data.get("type") == "datastore":
        score *= 2

    if asset_data.get("multi_tenant"):
        score *= 1.5

    return score


def _raa_normalize(raw_by_id: dict) -> dict:
    """Each raw score as a percent of the range across this model, floored at 1%, since 0%
    would suggest that an asset cannot be attacked at all."""
    if not raw_by_id:
        return {}
    values = list(raw_by_id.values())
    lo, hi = min(values), max(values)
    spread = (hi - lo) or 1
    return {aid: max((v - lo) / spread * 100, 1) for aid, v in raw_by_id.items()}


def compute_raa_by_id(model: dict) -> dict:
    """{technical_asset_id: RAA percent}, as Threagile computes it: raw attractiveness, normalized
    once, then a pivoting pass that adds up to a third of the gap to the most attractive asset
    each one can reach, then normalized again."""
    tech_assets = model.get("technical_assets") or {}
    data_assets_by_id = {da["id"]: da for da in (model.get("data_assets") or {}).values() if da.get("id")}
    id_to_asset = {a["id"]: a for a in tech_assets.values() if a.get("id")}

    raw = {aid: _raa_raw_attractiveness(a, data_assets_by_id) for aid, a in id_to_asset.items()}
    relative = _raa_normalize(raw)

    adjusted_raw = {}
    for aid, asset_data in id_to_asset.items():
        adjustment = 0.0
        for link in (asset_data.get("communication_links") or {}).values():
            target_id = link.get("target")
            if target_id not in relative:
                continue
            delta = relative[target_id] - relative[aid]
            if delta > 0:
                adjustment = max(adjustment, delta / 3)
        adjusted_raw[aid] = raw[aid] + adjustment

    return _raa_normalize(adjusted_raw)


def derive_internet_reachable(model: dict) -> set:
    """The ids of the assets that internet traffic reaches through an edge component, as the
    fork's applyOpenPath derives them. The walk starts at each asset that sets internet and either
    forwards or is an internet-side caller (an external entity or an out-of-scope asset), and
    follows business links. Every forwarding asset it reaches is included and walked through,
    and the first asset on a path that does not forward is included and ends that path."""
    by_id = {a["id"]: a for a in (model.get("technical_assets") or {}).values()
             if isinstance(a, dict) and a.get("id")}

    def forwards(asset):
        return bool(asset_technologies(asset) & OPEN_PATH_FORWARDING_TECHNOLOGIES)

    seen, reachable = {i for i, a in by_id.items() if a.get("internet")}, set()
    frontier = sorted(i for i in seen if by_id[i].get("out_of_scope")
                      or str(by_id[i].get("type")).strip() == "external-entity" or forwards(by_id[i]))
    while frontier:
        source = by_id[frontier.pop()]
        for link in (source.get("communication_links") or {}).values():
            target = link.get("target")
            if target not in by_id or str(link.get("usage")).strip() != "business" or target in seen:
                continue
            seen.add(target)
            reachable.add(target)
            if forwards(by_id[target]):
                frontier.append(target)
    return reachable


def load_raa_file(path: str, model: dict) -> tuple:
    """(RAA by asset id, ids of internet-exposed assets, raised CIA ranks by asset id) from the
    fork's analyze-raa output. A file that does not cover the model is an error, since a missing
    asset would otherwise score as low-value and unexposed without a message."""
    with open(path, encoding="utf-8") as f:
        assets = json.load(f)["technical_assets"]
    model_ids = {str(a["id"]) for a in (model.get("technical_assets") or {}).values()
                 if isinstance(a, dict) and a.get("id")}
    required = ("raa", "confidentiality", "integrity", "availability")
    missing = sorted(i for i in model_ids if any(field not in assets.get(i, {}) for field in required))
    if missing:
        sys.exit(f"Error: {path} has no RAA or ratings for {', '.join(missing)}. "
                 "Run analyze-raa on this model.")
    unknown = sorted(i for i in model_ids
                     if any(str(assets[i][field]).strip() not in CIA_RANK for field in required[1:]))
    if unknown:
        sys.exit(f"Error: {path} has a rating that is not a known value for {', '.join(unknown)}.")
    return ({i: a["raa"] for i, a in assets.items() if "raa" in a},
            {i for i, a in assets.items() if a.get("internet_exposed")},
            {i: _asset_cia_ranks(a) for i, a in assets.items()})


def compute_likelihood(definition: dict, asset_raa: float, internet_exposed: bool, adjust: int = 0) -> str:
    """The category's baseline_likelihood, plus an RAA step (+1 at or above
    RAA_LIKELIHOOD_THRESHOLD, -1 below RAA_LIKELIHOOD_LOW_THRESHOLD), plus +1 if the asset is
    internet-exposed (internet, or reached through an edge component, as in the fork's
    IsInternetExposed), plus `adjust`, clamped.

    The internet step never goes negative, since an unreachable asset is the ordinary case that
    the baseline already assumes. `adjust` is an optional one-level step from a model fact that
    a branch reads, such as a guardrail on a prompt-injection asset's request path."""
    baseline = LIKELIHOOD_ORDER.index(definition["baseline_likelihood"])
    if asset_raa >= RAA_LIKELIHOOD_THRESHOLD:
        raa_delta = 1
    elif asset_raa < RAA_LIKELIHOOD_LOW_THRESHOLD:
        raa_delta = -1
    else:
        raa_delta = 0
    exposed_delta = 1 if internet_exposed else 0
    return LIKELIHOOD_ORDER[_clamp(baseline + raa_delta + exposed_delta + adjust)]


def compute_impact(definition: dict, asset_data: dict, ranks: tuple = None) -> str:
    """The category's baseline_impact, plus the CIA step for the asset's rank on the dimension
    that the finding's STRIDE category threatens (see STRIDE_TO_CIA_DIMENSION), clamped. Mission
    criticality does not enter it. `ranks` are the asset's ranks as raised to its data (see
    raised_cia_ranks), and the asset's declared ratings are used without them."""
    baseline = IMPACT_ORDER.index(definition["baseline_impact"])
    c, i, a = ranks or _asset_cia_ranks(asset_data)
    dimension = STRIDE_TO_CIA_DIMENSION.get(definition.get("stride", ""))
    rank = {"confidentiality": c, "integrity": i, "availability": a}.get(dimension, max(c, i, a))
    cia_delta = CIA_RANK_TO_DELTA[rank]
    return IMPACT_ORDER[_clamp(baseline + cia_delta)]


# The program-level checks, each raised once against the system: (category, risk title, and when
# the check applies). MISSION_ESSENTIAL applies in a mission-essential or mission-critical model,
# and a tag applies where any in-scope asset carries it, such as a PIA wherever the system
# processes PII (E-Gov Act Sec. 208 requires one per system), or a post-quantum migration plan
# wherever it terminates TLS.
MISSION_ESSENTIAL = "mission-essential"
SYSTEM_CHECKS = (
    ("Untested Incident Response Plan", "Untested IR Plan Risk", MISSION_ESSENTIAL),
    ("DFARS 252.204-7012 72-Hour Cyber Incident Reporting Gap", "Breach Notification Gap Risk", MISSION_ESSENTIAL),
    ("Forensic Evidence Chain-of-Custody Gap", "Chain-of-Custody Gap Risk", MISSION_ESSENTIAL),
    ("Missing Privacy Impact Assessment", "Missing PIA Risk", "data:pii"),
    ("Missing Post-Quantum Cryptography Migration Plan", "Missing PQC Migration Plan Risk", "net:tls-terminator"),
)


# The tags that this module's own conditions read, beside the library's `triggers`. Every one is
# read from a technical asset, so validate_model.py warns when one sits only somewhere else.
CODE_READ_TAGS = frozenset({
    "ai:agent-memory", "ai:code-execution", "ai:indirect-prompt-input", "ai:user-prompt-input",
    "data:external-feed-ingest", "data:pii", "exception:direct-admin-access", "feature:search-index",
    "feature:websocket", "mgmt:self-managed-hardware", "mgmt:self-managed-network", "net:tls-terminator",
})


def finding_tag_groups() -> list:
    """The sets of tags that raise a finding. A library trigger fires on any one of its tags, so
    its tags form one set, while a tag that a condition in this module reads stands alone."""
    groups = [set(trigger["tags"]) for definition in load_risk_definitions().values()
              for trigger in definition.get("triggers") or []]
    return groups + [{tag} for tag in sorted(CODE_READ_TAGS)]


def system_name(model: dict) -> str:
    """The system a whole-system finding names, from the model title, which the template sets as
    "[Application] Threat Model" (so "Confluence Threat Model" gives "Confluence System"). The
    report labels the same findings with generate_report.py's system_label()."""
    name = " ".join(str(model.get('title') or '').split())
    if name.lower().endswith('threat model'):
        name = name[:-len('threat model')].strip()
    return f"{name} System" if name else "Whole System"


def compute_severity(likelihood: str, impact: str) -> str:
    product = WEIGHT[LIKELIHOOD_ORDER.index(likelihood)] * WEIGHT[IMPACT_ORDER.index(impact)]
    for threshold, severity in SEVERITY_THRESHOLDS:
        if product <= threshold:
            return severity
    return "critical"


def load_risk_definitions(path=RISK_DEFS_PATH) -> dict:
    """The library's categories by title, with each trigger's tags as a set. A malformed
    entry stops the run, since a category that cannot be scored or matched would otherwise drop
    out of every report without a trace."""
    with open(path, 'r', encoding='utf-8') as file:
        risk_defs = yaml.safe_load(file)['custom_risk_definitions']

    for key, definition in risk_defs.items():
        if 'risks_identified' not in definition:
            sys.exit(f"FATAL: Risk definition '{key}' is missing the required 'risks_identified' key.")
        if definition.get('baseline_likelihood') not in LIKELIHOOD_ORDER \
                or definition.get('baseline_impact') not in IMPACT_ORDER:
            sys.exit(f"FATAL: Risk definition '{key}' needs a valid 'baseline_likelihood' and "
                     f"'baseline_impact', which score every finding in the category.")
        if definition.get('data_breach_probability', 'possible') not in DATA_BREACH_PROBABILITIES:
            sys.exit(f"FATAL: Risk definition '{key}' has an unknown 'data_breach_probability'.")
        for trigger in definition.get('triggers') or []:
            if not trigger.get('title') or not trigger.get('tags') or set(trigger) - {'title', 'tags'}:
                sys.exit(f"FATAL: Risk definition '{key}' has a trigger without a 'title' and 'tags', "
                         f"or with an unknown key.")
            trigger['tags'] = set(trigger['tags'])
    return risk_defs


def inject_risks(yaml_file_path, output_path='threagile_injected.yml', raa_file=None):
    """Adds the custom findings to a model. raa_file is the fork's analyze-raa output, which the
    pipeline passes so that this engine and the fork's rules step on the same RAA, exposure, and
    ratings.
    Without it, both come from this module's own copies of the fork's logic, which the unit
    tests use and which do not resolve technology aliases."""
    # 1. Load the developer's Threagile YAML
    with open(yaml_file_path, 'r', encoding='utf-8') as file:
        model = yaml.safe_load(file)

    if not model:
        print("Error: Could not load YAML model.")
        sys.exit(1)

    # 2. Ensure individual_risk_categories exists
    if 'individual_risk_categories' not in model or model['individual_risk_categories'] is None:
        model['individual_risk_categories'] = {}

    # 3. Load the Baseline IL5 Risk Categories from the central risk library
    risk_defs = load_risk_definitions()
    # A trigger fires on an asset that carries any of its tags.
    tag_triggers = [(cid, trigger) for cid, definition in risk_defs.items()
                    for trigger in definition.get('triggers') or []]

    # 4. Scan Technical Assets for trigger tags
    model_is_mission_essential = mission_criticality(model) in MISSION_ESSENTIAL_OR_ABOVE
    if raa_file:
        raa_by_id, exposed_ids, ranks_by_id = load_raa_file(raa_file, model)
        print(f"RAA, internet exposure, and ratings read from {raa_file}")
    else:
        print("RAA, internet exposure, and ratings computed here, since no analyze-raa output "
              "was given")
        ranks_by_id = raised_cia_ranks(model)
        raa_by_id = compute_raa_by_id(model)
        exposed_ids = derive_internet_reachable(model)

    tech_assets = model.get('technical_assets') or {}

    # Graph indexes for the few branches that read links or trust boundaries: each asset's
    # technology, its directly containing trust boundary, and incoming links by target id.
    technologies_by_id = {a.get('id'): asset_technologies(a) for a in tech_assets.values()}
    assets_by_id = {a.get('id'): a for a in tech_assets.values()}
    boundaries = {b.get('id'): b for b in (model.get('trust_boundaries') or {}).values()}
    boundary_by_id = {}
    parent_by_boundary = {}
    for boundary in boundaries.values():
        for inside in boundary.get('technical_assets_inside') or []:
            boundary_by_id[inside] = boundary.get('id')
        for nested in boundary.get('trust_boundaries_nested') or []:
            parent_by_boundary[nested] = boundary.get('id')

    def network_boundary(asset_id):
        # Network-only semantics, as in the fork's rules and Threagile's built-ins: look through
        # execution-environment boundaries to the nearest enclosing network boundary.
        boundary = boundary_by_id.get(asset_id)
        for _ in range(4):
            if boundary is None or (boundaries.get(boundary) or {}).get('type') != 'execution-environment':
                return boundary
            boundary = parent_by_boundary.get(boundary)
        return boundary

    def reads_content(asset_data):
        # True when the asset has an outgoing link to a content source: a retrieval store or
        # pipeline, a tool server, another agent's gateway, or anything external or out of scope.
        for link in (asset_data.get('communication_links') or {}).values():
            target_id = link.get('target')
            target = assets_by_id.get(target_id) or {}
            if technologies_by_id.get(target_id, set()) & CONTENT_SOURCE_TECHNOLOGIES:
                return True
            if target.get('out_of_scope') or target.get('type', 'external-entity') == 'external-entity':
                return True
        return False

    data_assets_by_id = {d.get('id'): d for d in (model.get('data_assets') or {}).values()}

    def is_sensitive(confidentiality):
        return CIA_RANK.get(str(confidentiality or '').strip(), 0) >= SENSITIVE_CONFIDENTIALITY_RANK

    def handles_sensitive_data(asset_data):
        # The asset is rated confidential or above, or a data asset that it processes, stores,
        # sends, or receives is.
        data_ids = set(asset_data.get('data_assets_processed') or []) | set(asset_data.get('data_assets_stored') or [])
        for link in (asset_data.get('communication_links') or {}).values():
            data_ids |= set(link.get('data_assets_sent') or []) | set(link.get('data_assets_received') or [])
        return is_sensitive(asset_data.get('confidentiality')) or any(
            is_sensitive((data_assets_by_id.get(data_id) or {}).get('confidentiality')) for data_id in data_ids)

    def is_outbound_channel(target_id):
        # A link target that takes data outside the system: out of scope, external, or
        # internet-facing, and not model or operational infrastructure.
        target = assets_by_id.get(target_id) or {}
        if technologies_by_id.get(target_id, set()) & AGENT_INFRASTRUCTURE_TECHNOLOGIES:
            return False
        return bool(target.get('out_of_scope') or target.get('internet')
                    or target.get('type', 'external-entity') == 'external-entity')

    def has_outbound_channel(asset_data):
        # The agent's own links, and those of each in-scope tool server it calls, since the agent
        # decides what those tools do. A read-only link counts, because a lookup's query can carry
        # data out.
        for link in (asset_data.get('communication_links') or {}).values():
            target_id = link.get('target')
            if is_outbound_channel(target_id):
                return True
            target = assets_by_id.get(target_id) or {}
            if technologies_by_id.get(target_id, set()) & TOOL_SERVER_TECHNOLOGIES and not target.get('out_of_scope'):
                if any(is_outbound_channel(tool_link.get('target'))
                       for tool_link in (target.get('communication_links') or {}).values()):
                    return True
        return False

    def is_outside_caller(caller_id, own_network_boundary):
        # External (an external entity, out of scope, or internet-facing), or a frontend in a
        # different network boundary, the same test the fork's rules use.
        caller = assets_by_id.get(caller_id) or {}
        if caller.get('internet') or caller.get('out_of_scope') or caller.get('type', 'external-entity') == 'external-entity':
            return True
        return bool(technologies_by_id.get(caller_id, set()) & FRONTEND_TECHNOLOGIES) and \
            network_boundary(caller_id) != own_network_boundary
    incoming_by_target = {}
    for source in tech_assets.values():
        for link in (source.get('communication_links') or {}).values():
            incoming_by_target.setdefault(link.get('target'), []).append((source.get('id'), link))

    # Rogue access points and missing route origin validation are properties of a self-managed
    # network, not of each workload on it. Thus, they are raised once per network trust boundary
    # that holds self-managed assets, on its edge asset where one is modeled.
    def on_self_managed_network(asset):
        return not asset.get('out_of_scope') and 'mgmt:self-managed-network' in (asset.get('tags') or [])

    network_edge_holder = {}
    for asset in sorted(tech_assets.values(),
                        key=lambda a: (not (asset_technologies(a) & NETWORK_EDGE_TECHNOLOGIES), a.get('id') or '')):
        if on_self_managed_network(asset):
            network_edge_holder.setdefault(network_boundary(asset.get('id')), asset.get('id'))

    def record(cid, name, asset_id, likelihood, impact):
        """Adds one scored finding of category cid under the given risk name. A finding with no
        asset_id belongs to the system as a whole."""
        if cid not in model['individual_risk_categories']:
            model['individual_risk_categories'][cid] = {
                field: copy.deepcopy(value) for field, value in risk_defs[cid].items()
                if field not in ENGINE_ONLY_FIELDS}
        risks_dict = model['individual_risk_categories'][cid].setdefault('risks_identified', {})
        finding = {
            "severity": compute_severity(likelihood, impact),
            "exploitation_likelihood": likelihood,
            "exploitation_impact": impact,
            "data_breach_probability": risk_defs[cid].get("data_breach_probability", "possible"),
        }
        if asset_id:
            finding["most_relevant_technical_asset"] = asset_id
        risks_dict[name] = finding

    for asset_name, asset_data in tech_assets.items():
        # Every custom category asks about a control that this organization owns, which does not
        # apply to an out-of-scope asset that it neither owns nor controls.
        if asset_data.get('out_of_scope'): continue
        tags = asset_data.get('tags') or []
        asset_techs = technologies_by_id.get(asset_data.get('id'), set())
        asset_id = asset_data.get('id')
        asset_is_internet_reachable = asset_id in exposed_ids and not asset_data.get('internet')
        asset_is_internet_exposed = bool(asset_data.get('internet')) or asset_is_internet_reachable
        asset_raa = raa_by_id.get(asset_id, 1.0)
        incoming = incoming_by_target.get(asset_id, [])
        outgoing_targets = [link.get('target') for link in (asset_data.get('communication_links') or {}).values()]
        # A guardrail on the request path lowers prompt-injection likelihood one level. There are
        # two shapes:
        #   - sidecar: this asset calls an ai-guardrails asset to screen its traffic. The model
        #     cannot show a bypass here, so the link is trusted.
        #   - inline: ai-guardrails assets call this asset. It counts only when every caller other
        #     than monitoring is a guardrail, since any other caller reaches the asset unscreened.
        callers = [source for source, _ in incoming
                   if not technologies_by_id.get(source, set()) & {'monitoring', 'ai-observability-stack'}]
        inline_guarded = bool(callers) and all('ai-guardrails' in technologies_by_id.get(source, set()) for source in callers)
        sidecar_guarded = any('ai-guardrails' in technologies_by_id.get(target, set()) for target in outgoing_targets)
        guarded = inline_guarded or sidecar_guarded
        injection_delta = -1 if guarded else 0
        # Written from outside: an outside caller (see is_outside_caller) writes into this asset
        # through an incoming link that is not readonly.
        own_network_boundary = network_boundary(asset_id)
        written_from_outside = any(
            not link.get('readonly', False) and is_outside_caller(source, own_network_boundary)
            for source, link in incoming)

        # Adds one finding of category cid on this asset, scored for the asset.
        def inject(cid, title, likelihood_delta=0):
            definition = risk_defs[cid]
            likelihood = compute_likelihood(definition, asset_raa, asset_is_internet_exposed, likelihood_delta)
            record(cid, f"{title} at {asset_name}", asset_id, likelihood,
                   compute_impact(definition, asset_data, ranks_by_id.get(str(asset_id))))

        # --- 1. TAG-TRIGGERED CATEGORIES ---
        # A category whose only condition is a tag states it in the library (`triggers`), so the
        # rule and its text live in one place. The branches below cover the categories that read
        # a native field, a link, or a trust boundary.
        asset_tags = set(tags or [])
        for cid, trigger in tag_triggers:
            if asset_tags & trigger["tags"]:
                inject(cid, trigger["title"])

        # --- 1b. SOFTWARE BEHAVIORAL FEATURES ---
        # Search index abuse belongs to the search engine itself, or to an app tagged
        # feature:search-index whose search is built in, rather than to every app that calls a
        # modeled search engine.
        calls_search_engine = any(technologies_by_id.get(t, set()) & SEARCH_TECHNOLOGIES for t in outgoing_targets)
        if asset_techs & SEARCH_TECHNOLOGIES or ('feature:search-index' in tags and not calls_search_engine):
            inject("Search Index Abuse and Data Exposure", "Search Index Risk")
        # WebSocket: an incoming ws or wss link, or the feature:websocket tag where the protocol is
        # not modeled. Browser-facing: a caller whose technology is a browser, since CORS and
        # framing policies are browser mechanisms.
        accepts_websocket = any(link.get('protocol') in ('ws', 'wss') for _, link in incoming)
        if accepts_websocket or 'feature:websocket' in tags:
            inject("WebSocket Origin Validation and Authentication Gaps", "WebSocket Security Risk")
        browser_facing = any('browser' in technologies_by_id.get(source, set()) for source, _ in incoming)
        if browser_facing:
            inject("Permissive CORS and Missing Browser Framing/Content Policy", "CORS/Framing Policy Gap Risk")

        # --- 2. AI THREAT VECTORS ---

        # Prompt input surface (direct injection, jailbreak, system prompt extraction)
        if 'ai:user-prompt-input' in tags:
            inject("Direct Prompt Injection and Jailbreak", "Direct Prompt Injection Risk", injection_delta)

        # Indirect injection surface (emails, docs, web content fed to LLM)
        if 'ai:indirect-prompt-input' in tags:
            inject("Indirect Prompt Injection and Goal Hijack", "Indirect Prompt Injection Risk", injection_delta)

        if asset_techs & RAG_PIPELINE_TECHNOLOGIES:
            # RAG retrieval is inherently an indirect prompt injection surface -- unless the asset
            # is already tagged ai:indirect-prompt-input, which injected the same category above.
            if 'ai:indirect-prompt-input' not in tags:
                inject("Indirect Prompt Injection and Goal Hijack", "RAG Indirect Injection Risk", injection_delta)

        if asset_techs & AGENT_ORCHESTRATOR_TECHNOLOGIES:
            # An orchestrator that reads content inherits indirect injection, since retrieved
            # documents, tool results, and other agents' messages reach the model as context. An
            # agent that talks only to its LLM and its own stores has no such path.
            if 'ai:indirect-prompt-input' not in tags and reads_content(asset_data):
                inject("Indirect Prompt Injection and Goal Hijack", "Agent Indirect Injection Risk", injection_delta)
            # The three conditions that together let injected content send data out: untrusted
            # content, sensitive data, and a channel that leaves the system. Each is harmless
            # alone, so the finding needs all three on one agent.
            reads_untrusted = 'ai:indirect-prompt-input' in tags or reads_content(asset_data)
            if reads_untrusted and handles_sensitive_data(asset_data) and has_outbound_channel(asset_data):
                inject("Agent Data Exfiltration Path", "Agent Exfiltration Path Risk", injection_delta)

        # Agent persistent memory (memory/thread poisoning, chat history manipulation); one level
        # more likely when the memory is written from outside its trust boundary.
        if 'ai:agent-memory' in tags:
            # Internet exposure already adds +1 in compute_likelihood, so the outside-writer step
            # applies only to an asset that is not exposed.
            memory_step = 1 if written_from_outside and not asset_is_internet_exposed else 0
            inject("Agent Memory and Context Poisoning", "Agent Memory Poisoning Risk", memory_step)

        # Code the agent or tool runs itself (ASI05, AST06). It is one level more likely on an
        # explicitly physical machine, with no VM, container, or serverless boundary, while a
        # missing machine field takes no step.
        if 'ai:code-execution' in tags:
            unisolated = asset_data.get('machine') == 'physical'
            inject("Unexpected Code Execution and Weak Sandbox", "Code Execution Risk", 1 if unisolated else 0)

        if asset_techs & MULTI_AGENT_GATEWAY_TECHNOLOGIES:
            # A multi-agent gateway inherits indirect prompt injection, since agents treat other
            # agents' messages as instructions. The tag check avoids injecting the same category
            # twice under two titles.
            if 'ai:indirect-prompt-input' not in tags:
                inject("Indirect Prompt Injection and Goal Hijack", "Cross-Agent Injection Risk", injection_delta)

        # --- 3. POLICY EXCEPTIONS (Explicit Bad) ---
        # Direct admin access waiver. Where the built-in unguarded-access-from-internet already
        # raises the exposure (a non-VPN link from an internet-side caller to an asset rated
        # confidential or critical, its gate mirrored here), the waiver is recorded as accepted on
        # that finding instead. Thus, this fires only where the built-in stays silent: a
        # lower-value VM, or an admin path the model does not draw as a link.
        if 'exception:direct-admin-access' in tags:
            built_in_covers = (
                max(ranks_by_id.get(str(asset_id), _asset_cia_ranks(asset_data))[:2]) >= 3
                and any(is_internet_side_caller(assets_by_id.get(source) or {}) and not link.get('vpn')
                        for source, link in incoming))
            if not built_in_covers:
                inject("Policy Exception: Direct Admin Access", "Admin Access Waiver")

        # --- 4. INFRASTRUCTURE BASELINE (Absence of Good) ---

        # Public endpoint: internet-facing, and called by an out-of-scope or external-entity asset.
        # A public DNS name belongs to such an asset, not to one behind it, nor to a device that
        # carries only outbound traffic.
        public_endpoint = bool(asset_data.get('internet')) and any(
            (assets_by_id.get(source) or {}).get('out_of_scope')
            or (assets_by_id.get(source) or {}).get('type', 'external-entity') == 'external-entity'
            for source, _ in incoming)
        if public_endpoint:
            inject("Dangling DNS Record and Subdomain Takeover", "Dangling DNS Risk")

        # Network detection gap, on the public endpoint or an asset that internet traffic reaches,
        # since a sensor at the edge does not cover traffic to the application a few hops behind.
        if public_endpoint or asset_is_internet_reachable:
            inject("Network Intrusion Detection and Traffic Anomaly Blind Spot", "Network IDS Blind Spot Risk")

        # Physical host hardening applies only to self-managed bare metal, since a cloud provider
        # owns the hypervisor host under a VM.
        if asset_data.get('machine') == 'physical' and 'mgmt:self-managed-hardware' in tags:
            inject("Self-Managed Out-of-Band Management Controller Compromise", "BMC Compromise Risk")
            inject("Self-Managed Below-OS Firmware Persistence Gap", "Firmware Persistence Risk")
            inject("Self-Managed Boot Integrity Bypass", "Boot Integrity Risk")

        # --- 5. DATA GOVERNANCE AND LIFECYCLE ---
        if 'data:external-feed-ingest' in tags or asset_techs & DATASET_STORE_TECHNOLOGIES:
            inject("Missing Data Provenance and Lineage Chain-of-Custody", "Data Provenance Gap Risk")

        # --- 6. INCIDENT-RESPONSE READINESS ---

        # Containment disposition, on internet-reachable, exception-bearing, and CDS-interface
        # assets, and on every asset in a mission-essential model. It reads the derived
        # reachability rather than zone:dmz, since the likely compromise target is usually the
        # application behind the edge.
        if (model_is_mission_essential
                or asset_is_internet_reachable
                or any(tag.startswith('exception:') for tag in tags)
                or any(tag.startswith('cds:') for tag in tags)):
            inject("Undocumented Incident Containment Disposition", "Containment Disposition Gap Risk")

        # --- 7. NETWORK SEGMENTATION AND PERIMETER (SELF-MANAGED) ---
        if 'mgmt:self-managed-network' in tags:
            # Containers are left to the fork's missing-network-micro-segmentation, which also
            # honors a modeled namespace-isolation boundary.
            if asset_data.get('machine') != 'container':
                inject("No Macro or Micro-Segmentation of Self-Managed Network", "Self-Managed Segmentation Gap Risk")
            if network_edge_holder.get(network_boundary(asset_data.get('id'))) == asset_data.get('id'):
                inject("Rogue Access Point and Evil-Twin Credential Harvesting on Self-Managed Wireless", "Rogue AP Risk")
                inject("Missing Route Origin Validation on Self-Managed External Routing", "Missing RPKI Validation Risk")

    # The program facts in SYSTEM_CHECKS are each raised once, against the system rather than any
    # one asset (its risk_tracking key is the bare category id). Likelihood stays at the baseline,
    # as in the fork's whole-model checks, since no one asset's attractiveness or exposure says
    # anything about the program. Impact takes the highest CIA step among the assets the check
    # covers, which is what the gap puts at stake.
    in_scope = [a for a in tech_assets.values() if not a.get('out_of_scope')]
    for cid, title, applies in SYSTEM_CHECKS:
        if applies == MISSION_ESSENTIAL:
            covered = in_scope if model_is_mission_essential else []
        else:
            covered = [a for a in in_scope if applies in (a.get('tags') or [])]
        if not covered:
            continue
        definition = risk_defs[cid]
        impact = max((compute_impact(definition, a, ranks_by_id.get(str(a.get('id'))))
                      for a in covered), key=IMPACT_ORDER.index)
        record(cid, f"{title} for {system_name(model)}", None, definition["baseline_likelihood"], impact)

    # 5. Convert to custom_risk_categories, a list of categories with a 'title' field. The
    # title-keyed dict above only makes inject()'s lookups convenient. Threagile silently drops an
    # unrecognized top-level key, so writing the dict under its old name would produce no custom
    # findings at all.
    custom_categories_by_title = model.pop('individual_risk_categories')
    model['custom_risk_categories'] = []
    for title, category in custom_categories_by_title.items():
        category = dict(category)
        category['title'] = title
        model['custom_risk_categories'].append(category)

    # 6. Save the enriched YAML
    with open(output_path, 'w', encoding='utf-8') as file:
        yaml.dump(model, file, sort_keys=False, allow_unicode=True)

    print(f"Successfully generated {output_path}")

if __name__ == "__main__":
    inject_risks(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'threagile_injected.yml',
                 sys.argv[3] if len(sys.argv) > 3 else None)