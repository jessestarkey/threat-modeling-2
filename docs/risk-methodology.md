# Risk Scoring Methodology

This document is the full technical reference for how each finding's Likelihood, Impact, and
Severity are computed in this repository's threat model reports. The report's own Risk Methodology
section (in `templates/report.html.jinja` and `templates/report.md.jinja`) states what the scoring
does, in a form short enough for a broad audience. This document gives the exact formulas and
the reasons behind each design choice. It is written for anyone
reviewing the methodology itself, such as an ISSO, an AO, an assessor, or a new team member.

Having said that, this document is a narrative reference, not the source of truth. The scoring
logic lives in code: `models/central-security-repo/core-policies/inject_risks.py` for the custom
engine, and the fork of Threagile (`jessestarkey/threagile`) for the built-in and script rules.
Where a number here disagrees with the code, the code is right and this document is stale (see
[Keeping this in sync](#keeping-this-in-sync)).

## Contents

- [The three rule layers](#the-three-rule-layers)
- [Relative Attacker Attractiveness (RAA)](#relative-attacker-attractiveness-raa)
- [Likelihood](#likelihood)
- [Impact](#impact)
- [Severity](#severity)
- [How the layers differ](#how-the-layers-differ)
- [Why the layers stay separate](#why-the-layers-stay-separate)
- [Risk calibration](#risk-calibration)
- [Differences from upstream Threagile](#differences-from-upstream-threagile)
- [Rule scope](#rule-scope)
- [Mission criticality](#mission-criticality)
- [Application features, requirement tailoring, and security design](#application-features-requirement-tailoring-and-security-design)
- [Source of truth, by topic](#source-of-truth-by-topic)
- [Keeping this in sync](#keeping-this-in-sync)
- [Appendix: Calibration table](#appendix-calibration-table)

## The three rule layers

Every finding in a report comes from one of three rule layers. They detect risks in different
ways, but they score them the same way: each rule supplies a baseline Likelihood and Impact, the
baseline is adjusted for the asset the finding lands on, and the two results combine into
Severity through one shared formula.

| | Built-in rules | Script rules | Custom engine |
|---|---|---|---|
| What they are | Threagile's 42 compiled Go rules, in the fork. Seven are model-authoring checks, so 35 are cataloged as threats. | 65 YAML rules in the fork's scripting language, mostly IL5-specific (AI, CDS, container and VM hardening, mission systems) | 89 categories in `09-custom-risks-lib.yml`, injected by `inject_risks.py` |
| Where they run | Inside the Threagile binary | Inside the Threagile binary | Before Threagile runs, as preprocessing |
| Baseline | Set in each rule's code | Stated once in each rule's YAML | `baseline_likelihood` and `baseline_impact` on each category |
| Likelihood steps | RAA step, internet step, rule-specific steps | The same | The same |
| Impact step | Symmetric CIA step on the STRIDE-mapped dimension | The same | The same |
| Report text | `10-threagile-builtin-risks-lib.yml` | Inline in each rule's YAML | `09-custom-risks-lib.yml` |

The shared arithmetic lives in the fork's `pkg/types/risk_scoring.go`, which both fork layers
call. Specifically, the built-in rules call it through `computeLikelihood()` and the impact helpers
in `pkg/risks/builtin/helpers.go`, and the script rules call it through the `adjust_likelihood`,
`adjust_impact`, `adjust_impact_rank`, and `cia_rank` functions of the scripting language. The
custom engine is Python and cannot call into the binary, so `inject_risks.py` mirrors the same
constants. Thus, the three layers share one scoring mechanism in two copies, kept in step by the
drift tests (see [Drift checks](#drift-checks)).

## Relative Attacker Attractiveness (RAA)

RAA estimates how appealing an asset is as a target, relative to the rest of the model, and every
layer uses it for the Likelihood step. The fork computes RAA in `pkg/model/raa.go`, and its
`analyze-raa` command writes the scores to `raa.json` before the custom findings are injected, so
`inject_risks.py` reads the same values that the fork's rules read. The custom engine keeps no
copy of the formula, so the fork's scores are the only ones. An out-of-scope asset scores 0 before
normalization and takes no pivoting adjustment. For every other asset, the formula has eight
steps, and each step below gives the term it adds.

### Step 1: The asset's own ratings

Each of the asset's Confidentiality, Integrity, and Availability ranks (0 to 4) is looked up in a
weight table drawn from the Fibonacci sequence. The fork first raises each rank to the highest rank
among the data the asset stores, processes, or carries over its own links, so an asset is never
rated below its data. Because the weights grow non-linearly, the jump from confidential to strictly
confidential counts for much more than the jump from public to internal, so the top tier dominates
the score. There are six tables, one Confidentiality and Criticality pair for each context a rating
can apply in (Criticality covers both Integrity and Availability, since Threagile does not separate
them for RAA):

| Rank | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| The asset's own Confidentiality | 8 | 13 | 21 | 34 | 55 |
| The asset's own Integrity and Availability | 5 | 8 | 13 | 21 | 34 |
| Confidentiality of a data asset it processes or stores | 5 | 8 | 13 | 21 | 34 |
| The same, Integrity and Availability | 3 | 5 | 8 | 13 | 21 |
| Confidentiality of a data asset sent or received over a link | 2 | 3 | 5 | 8 | 13 |
| The same over a link, Integrity and Availability | 2 | 3 | 5 | 8 | 13 |

All six rows are windows onto one sequence (2, 3, 5, 8, 13, 21, 34, 55). An asset's own rating
starts three steps further in than data it only transfers, so an asset counts for more than the data
passing through it. Additionally, Confidentiality sits one step above Criticality, since RAA mainly
measures what makes an asset worth attacking to read or steal. The exception is the transferred
tier, where the two are equal, so intercepting data in transit counts the same for disclosure and
corruption.

With $(c, i, a)$ as the asset's raised ranks, $C_A$ as the first row, and $K_A$ as the second, this
step contributes:

$$C_A[c] + K_A[i] + K_A[a]$$

### Step 2: Data the asset processes or stores

Each such data asset adds a weighted contribution from the processed-or-stored tables.
Confidentiality and Integrity are also multiplied by the data asset's `quantity` (very-few 1, few 2,
many 3, very-many 5), while Availability is added at its raw weight. This asymmetry is Threagile's
own formula (`raa.go`: "Multiplied by the quantity values of the data asset for C and I (not A)").
The processed set is wider than the model's `data_assets_processed` list. It also holds every data
asset the asset stores, every data asset on its own links, and every data asset on a link that
targets it. A stored data asset therefore counts twice, once as stored and once as processed.

A data asset $d$ has ranks $(c_d, i_d, a_d)$ and quantity factor $q_d$. With $C_{PS}$ as
the third row and $K_{PS}$ as the fourth, its weight is:

$$w_{PS}(d) = q_d \, C_{PS}[c_d] + q_d \, K_{PS}[i_d] + K_{PS}[a_d]$$

With $P(x)$ as the processed set of asset $x$ and $S(x)$ as the data assets it stores, this step
contributes:

$$\sum_{d \in P(x)} w_{PS}(d) + \sum_{d \in S(x)} w_{PS}(d)$$

### Step 3: Data the asset transfers

Each data asset sent or received over the asset's links adds a smaller contribution from the
transferred tables, scaled the same way. With $C_T$ as the fifth row and $K_T$ as the
sixth, the weight of data asset $d$ is:

$$w_{T}(d) = q_d \, C_{T}[c_d] + q_d \, K_{T}[i_d] + K_{T}[a_d]$$

With $L(x)$ as the asset's own communication links and $D(e)$ as the data sent and received over
link $e$, this step contributes:

$$\sum_{e \in L(x)} \sum_{d \in D(e)} w_{T}(d)$$

### Step 4: Technology multiplier

The sum is scaled by the asset's technology. A reverse proxy, load balancer, or private endpoint is
divided by 5.5 and a monitoring asset by 5, since each is a conduit. In contrast, a vault, build
pipeline, source repository, or artifact registry is doubled, an identity provider or identity
store is multiplied by 2.5, and a container platform by 5. An asset of type datastore with no more
specific multiplier is doubled. The multiplier is written $m(x)$, and it is 1 for an asset that
this step does not name.

### Step 5: Multi-tenancy

A `multi_tenant` asset is multiplied by 1.5. This factor is written $t(x)$, and it is 1 otherwise.
Steps 1 to 5 together give the raw score, which is 0 for an out-of-scope asset:

$$R(x) = \Big[\, C_A[c] + K_A[i] + K_A[a] + \sum_{d \in P(x)} w_{PS}(d) + \sum_{d \in S(x)} w_{PS}(d) + \sum_{e \in L(x)} \sum_{d \in D(e)} w_{T}(d) \,\Big] \cdot m(x) \cdot t(x)$$

### Step 6: First normalization

Every raw score is normalized to 0 to 100% against the lowest and highest raw scores in this model,
and a result of 0% becomes 1%. This pass exists only to give step 7 comparable values. The
normalization of a score $s$ is taken over the raw scores of every asset $v$ in the model, and the
denominator is 1 when every raw score is equal:

$$N(s) = \begin{cases} p & p > 0 \cr 1 & \text{otherwise} \end{cases} \qquad p = 100 \cdot \frac{s - \min_v R(v)}{\max_v R(v) - \min_v R(v)}$$

### Step 7: Pivoting

An asset inherits up to a third of the gap between its normalized score and that of the most
attractive asset it can reach directly over its links. As a result, a plain-looking front-door asset
with a path to a vault or identity provider scores higher than its own ratings suggest. The
adjustment is added to the raw score from step 5. With $T(x)$ as the assets that the asset's links
target, the adjustment is as follows, and it is 0 for an asset with no link targets and for an
out-of-scope asset:

$$A(x) = \max\left(0, \; \max_{y \in T(x)} \frac{N(R(y)) - N(R(x))}{3}\right)$$

$A(x)$ is a difference of normalized scores, so this step adds percentage points to a raw score.
Threagile mixes the two units this way, and this framework keeps its formula.

### Step 8: Second normalization

The adjusted raw scores are normalized again, against the same lowest and highest raw scores as in
step 6, and this pass gives the final RAA. The double pass is Threagile's own design
(`calculatePivotingNeighbourEffectAdjustment()` works on normalized values before `applyRAA()`
normalizes again), and it is kept as is. The final score is:

$$\mathrm{RAA}(x) = N\big(R(x) + A(x)\big)$$

**Limitation.** Because of that final normalization, RAA is relative to the model rather than an
absolute scale. For example, "40% or more" means a different absolute attack-worthiness in a
three-asset model than in a fifty-asset one. This framework keeps Threagile's formula rather than
correcting it, since a corrected formula would no longer match the binary's RAA, and the change
has not been validated against the rules that consult it.

## Likelihood

A finding's Likelihood starts from its rule's baseline and takes up to three kinds of step, each
one level, with the result clamped to the four-level scale (Unlikely, Possible, Likely, Very
Likely). With the levels numbered 0 to 3 from Unlikely, a finding on asset $x$ takes:

$$\ell = \mathrm{clamp}_{[0,3]}\Big( \ell_0 + \delta_{\mathrm{RAA}}(x) + \delta_{\mathrm{net}}(x) + \delta_{\mathrm{rule}} \Big)$$

$$\delta_{\mathrm{RAA}}(x) = \begin{cases} +1 & \mathrm{RAA}(x) \ge 40.0 \cr -1 & \mathrm{RAA}(x) < 15.0 \cr 0 & \text{otherwise} \end{cases} \qquad \delta_{\mathrm{net}}(x) = \begin{cases} +1 & x \text{ sets internet or sits on an open path} \cr 0 & \text{otherwise} \end{cases}$$

- $\ell_0$ is the rule's `baseline_likelihood`.
- $\delta_{\mathrm{rule}}$ is the sum of any steps a rule takes from model facts, such as $-1$ on a
  DevOps link.
- $\mathrm{clamp}_{[0,3]}$ holds the result to the four-level scale.

**The RAA step.** The 40.0 threshold matches the value that Threagile's RAA-aware rules already
used, rather than being tuned separately. The 15.0 threshold lets Likelihood step down for an asset
that is clearly low-value relative to the model. Without it, every baseline would be a floor, and
Likelihood could only rise as a model grows. Additionally, 15.0 sits well below 40.0 rather than
mirroring it (at 60.0), so an asset must be clearly low-value, not merely below average, to step
down.

**The internet step.** An asset takes the step in two cases. The first is the native `internet:
true`, which marks the edge component that the internet connects to directly. The second is an
**open path**: internet traffic reaches the asset through that edge, typically the application
behind a gateway, since most vulnerability classes pass through a WAF untouched. The author sets
only `internet`, because several triggers treat an asset with `internet: true` as an internet-side
caller, so setting it on the application would make every one of its backend calls look like
internet traffic. The rules that are gated on an outside caller count the first asset on an open
path as one, since it relays the requests it receives, and they stop there.

The fork derives the open path from the links, and no field sets it. The walk starts at each asset
with `internet: true` that either forwards or is an internet-side caller (an external entity or an
out-of-scope asset), and follows business links. An in-scope application that sets `internet` ends
its own path, since its backend calls are not internet traffic. An asset is on an open path when (1)
the walk reaches it through forwarding assets alone, and (2) it is a forwarding asset or the first
asset on its path that is not one. A forwarding asset is one whose technology the fork marks
`open_path_forwarding`: a gateway, an AI gateway, an AI guardrail, a load balancer, a reverse proxy,
a WAF, an IPS, a service mesh, or a private endpoint. That attribute differs from
`traffic_forwarding`. It adds the gateways, the service mesh, and the guardrail, which act on a
request and still hand it on, and it leaves out the cross-domain devices and the network encryptor,
whose far side is another enclave. A guardrail counts because it usually sits inline, like a WAF.
Where one runs beside the application as a sidecar, the walk marks one asset too many, which is the
direction this grade is meant to fail in. Authentication on a link does not end the walk, since a
certificate between a proxy and an application authenticates the proxy, not the party whose request
it forwards. The fork writes the result with each asset's RAA through its `analyze-raa` command, and
the custom engine reads that file, so every layer steps on the same values.

On one hand, a derived grade can be too high. One ingress controller can serve both an
internet-facing login flow and a separate internal flow, and the walk cannot tell which outbound
links continue the internet-facing one. On the other hand, a declared field fails low: the eight
models of the first program to use this framework declared it on no asset, and the validator's
warning did not change that. The grade is derived because an asset graded too high shows a finding
that a reviewer can close in risk tracking with a reason, while an asset graded too low hides one.
For the same reason, no field lowers the grade, and both the fork and `validate_model.py` reject a
model that still sets the retired `internet_reachable`. The step is one-directional, since an
asset that is not reachable is the ordinary case that the baseline already assumes. Finally,
`zone:dmz` stays narrower, meaning an asset that directly receives hostile traffic, and the rules
that need that meaning (such as Missing WAF) read it instead.

**Every rule takes the internet step.** The step applies the same way across all three layers, as
the impact step does. The built-in rules apply it in `computeLikelihood()`, the script rules in
`adjust_likelihood`, which takes the asset itself rather than its RAA, and the custom engine in
`compute_likelihood()`. A rule that also uses exposure to decide whether it fires, such as an AI
rule gated on requests from outside its trust boundary, still takes the step, since an outside
caller can be another internal boundary, while an internet-exposed asset faces the whole internet.
Where a rule adds its own step for the same fact, the rule drops that step on an exposed asset
instead, as Agent Memory and Context Poisoning does for an outside writer.

## Impact

A finding's Impact starts from its rule's baseline and takes one symmetric step from a CIA rank,
clamped to the four-level scale (Low, Medium, High, Very High). With the levels numbered 0 to 3
from Low, and the asset's rank $k$ on the threatened dimension numbered 0 to 4, a finding takes:

$$j = \mathrm{clamp}_{[0,3]}\Big( j_0 + \delta_{\mathrm{CIA}}(k) \Big) \qquad \delta_{\mathrm{CIA}}(k) = \begin{cases} -1 & k \le 1 \cr 0 & k = 2 \cr +1 & k \ge 3 \end{cases}$$

- $j_0$ is the rule's `baseline_impact`.
- The threatened dimension is `STRIDE_TO_CIA_DIMENSION[stride]`, and $k$ is the highest of the
  asset's three ranks where the STRIDE category maps to no dimension.
- Ranks 0 and 1 are public and internal (archive and operational), rank 2 is restricted
  (important), and ranks 3 and 4 are confidential and strictly confidential (critical and
  mission-critical).

Thus, a baseline Impact is the impact on a restricted or important asset, in every layer.

**The rank is the raised rank.** The fork's parser raises each of an asset's three ratings to the
highest among the data that the asset stores, processes, or carries over its own links, so an
asset is never rated below its data. A rule that steps on the asset's own ratings uses the raised
rank in every layer, while a rule that steps on another source is described under "Rating
sources" below. The fork's rules read the raised rank from the parsed model, and the fork's
`analyze-raa` command writes it to `raa.json`, where the custom engine reads it. Without that
file, `raised_cia_ranks()` in `inject_risks.py` applies the same rule, and tests in both
repositories cover each source of the raise.

On one hand, the raise ignores how an asset handles its data, so an asset that only forwards a
credential it lists as processed is rated as high as the vault that stores it. On the other hand,
a declared rating fails low when an author under-rates an asset, and federal categorization takes
the same high water mark, per security objective, across the information types on a system (FIPS
199). This framework keeps the raise because it fails high, and applies it per asset, which is
this framework's extension of a rule written for a whole system.

Having said that, the raise has three limits. First, it flattens a model in which most assets
touch one highly rated data asset, since their ratings then no longer separate them. Second, it
counts only the links that an asset initiates, so a client that sends a credential is raised while
the server that receives it is not. Third, Availability transfers poorly: a credential rated
critical for Availability raises every asset that consumes it, though that rating describes the
store that must serve it. Moving the raise after the fork's link processing would resolve the
second limit, and leaving Availability out of the raise for consumed data would resolve the
third. Neither is done here, since each changes findings in all three layers.

**One dimension, not the highest of three.** The step uses the dimension that the finding's STRIDE
category threatens. For instance, a denial-of-service finding steps on Availability alone, so an
asset with high Confidentiality but low Availability does not inflate a threat to its
availability. The mapping is:

| STRIDE category | CIA dimension |
|---|---|
| information-disclosure | confidentiality |
| spoofing | integrity |
| tampering | integrity |
| repudiation | integrity |
| denial-of-service | availability |
| elevation-of-privilege (or unmapped) | the highest of C, I, and A |

Spoofing maps to Integrity rather than Confidentiality. Microsoft's STRIDE pairs spoofing with
authentication, which is not one of the three ratings a Threagile asset carries. The direct
consequence of a spoofing finding (an impersonated identity, a forged token, a bypassed
authentication check) is that the authentication decision itself lost its integrity, while what
the attacker does next is a downstream consequence. This matters most in the Identity focus area,
where nearly every finding is spoofing, since an identity broker or certificate authority is
valued mainly for its Integrity.

However, the mapping fits one minority case poorly. Spoofing also covers infrastructure
impersonation, such as a rogue access point, where the consequence (credentials intercepted over
the air) is a confidentiality event. The mapping is one global table that a category cannot
override, and changing those categories' STRIDE value to route around it would misstate them.
Thus, they stay spoofing, and the trade-off is accepted in favor of the identity cases.

**Rating sources.** A rule's rank comes from whichever ratings best describe what the finding
endangers: the asset's own ratings, the highest rating among the data it processes, or the data on
the link. The injection, deserialization, and code backdooring rules use the higher of
Confidentiality and Integrity, since those threats both read and alter data. Finally, the two
whole-model checks, `missing-build-infrastructure` and `missing-identity-store`, take no step,
since they report against the system rather than any one asset.

**No model-wide step.** The model's mission criticality does not change Impact (see
[Mission criticality](#mission-criticality)). Every asset carries its own justified CIA rating, so
a model-wide step would mostly inflate assets rated lower than the system around them. An asset
that matters more than its rating suggests should have its rating corrected instead.

## Severity

Likelihood and Impact combine the same way in all three layers. Each level carries a
Fibonacci-spaced weight (1, 2, 3, 5), the two weights are multiplied, and the product is bucketed
by threshold: 1 or less is Low, 3 or less is Medium, 6 or less is Elevated, 15 or less is High, and
anything higher is Critical. With Likelihood level $\ell$ and Impact level $j$ each numbered 0 to
3:

$$p = W[\ell] \cdot W[j], \qquad W = (1, 2, 3, 5)$$

$$\mathrm{Severity} = \begin{cases} \text{Low} & p \le 1 \cr \text{Medium} & 1 < p \le 3 \cr \text{Elevated} & 3 < p \le 6 \cr \text{High} & 6 < p \le 15 \cr \text{Critical} & p > 15 \end{cases}$$

| | Low (1) | Medium (2) | High (3) | Very-High (5) |
|---|---|---|---|---|
| **Unlikely (1)** | Low | Medium | Medium | Elevated |
| **Possible (2)** | Medium | Elevated | Elevated | High |
| **Likely (3)** | Medium | Elevated | High | High |
| **Very-Likely (5)** | Elevated | High | High | Critical |

Across the 16 cells, this gives Low 1, Medium 4, Elevated 5, High 5, and Critical 1. Critical
appears only where both axes are at their maximum.

**Why Fibonacci weights.** The real-world jump from the third tier to the fourth (Likely to Very
Likely, or High to Very High) is larger than the jump from the first to the second, and equal
linear steps understate it. This is the same reasoning as RAA's weight tables. The weights also
separate cases that linear weights would tie: Possible and Medium (moderate on both axes) does not
score the same as Unlikely and Very High (rare but catastrophic). Additionally, the product keeps
Critical rare on its own, with no hand-picked exception cells.

## How the layers differ

Though the scoring mechanism is shared, each layer has its own detection logic and a few scoring
exceptions.

**Built-in rules.** Detection logic, meaning whether a rule fires on an asset or link at all, comes
from upstream Threagile. This framework treats it as given, apart from the differences listed under
[Differences from upstream Threagile](#differences-from-upstream-threagile). On scoring, three
groups of rules depart from the usual steps:
- **The seven model-authoring checks** (an incomplete model, unnecessary assets, links, or data,
  and mismatched link or boundary content) flag mistakes in how the model was written, not
  threats. They keep flat ratings, and the report lists them as model failures.
- **Two rules gate on RAA.** `missing-hardening` fires only at an RAA of 55% (40% for high-value
  asset types), and `missing-network-segmentation` uses a similar gate. Both gates sit at or above
  the 40.0 RAA threshold, so every asset that passes the gate also takes the RAA step. The gate
  decides whether the risk applies, while the step scores it.
- **Whole-model checks.** `missing-build-infrastructure`, `missing-identity-store`, and
  `missing-vault` each raise one finding against the system rather than an example asset, so the
  finding names no asset and its `risk_tracking` key is the bare category id. All three keep a flat
  Likelihood: Unlikely for the first two, and Possible for `missing-vault`, one level below the
  hardcoded secrets it would enable. The first two also keep a flat Low Impact, while
  `missing-vault` takes the CIA step for the most confidential data in the model. Additionally, the
  shared-runtime and trust-boundary findings of `missing-cloud-hardening` and
  `mixed-targets-on-shared-runtime` score the runtime or boundary itself, so they keep a flat
  Likelihood.

**Script rules.** Each script states its baseline once and calls the shared scoring functions,
adding its own steps from model facts. Because the language has no cross-file sharing, those
functions are built into the language rather than written in each file. The scripts take the
internet step through those functions, as described under [Likelihood](#likelihood), and each
carries its own report text (description, impact, ASVS, cheat sheet, action, mitigation, detection
logic, references, risk assessment, and false positives).

**ASVS and AISVS references.** Two optional fields name the OWASP verification requirements a rule
breaks. First, `asvs` names the ASVS 5.0 chapter that holds the rule's application requirement, such
as "V1 - Encoding and Sanitization". Second, `aisvs` names, for AI rules, the OWASP AISVS 1.01
sections that hold the matching AI requirements, such as "C2.1 - Prompt Injection Defenses". AISVS
is cited by section rather than chapter, since its chapters are broad, and each section matches a
requirement table in library 02. A rule has neither field when neither standard has a verifiable
requirement for its subject, which covers infrastructure, network, cross-domain, response, and
recovery risks, and the index resilience of AI retrieval. ASVS 5.0 removed the 4.0 Architecture and
Malicious Code chapters for that reason, since their requirements were either out of scope or not
verifiable in an application. Those rules rely on their NIST SP 800-53 or other references instead,
and the report omits an empty line.

**Custom engine.** `inject_risks.py` matches each technical asset against its categories
and writes each match into the model's `custom_risk_categories`, with Likelihood, Impact, and
Severity computed for that asset. A category that a tag alone decides states its trigger tags in
its `triggers` list in `09-custom-risks-lib.yml`, while a category that reads a native field, a
link, or a trust boundary is a branch in the engine. Each category's baseline is grounded in CWE's
"Likelihood of Exploit" or the matching OWASP Top 10 entry where a real mapping exists, and in
expert judgment where none does. The baseline carries most of the signal, while the steps are small
and bounded. Some categories also take a one-level rule-specific step from a model fact, such as a
guardrail on a prompt-injection asset's request path.

**No tag stops a finding.** A tag records what an asset is or does, and no tag records that a
control is in place. A custom finding therefore stays open until a reviewer disposes of it in
`risk_tracking`, as mitigated where the control is confirmed, which is the same route the script
rules use. On one hand, a tag that confirms a control keeps a first report shorter. On the other
hand, such a tag carries no justification, ticket, reviewer, or date, it never expires, and the
finding it stops leaves no trace in the report. Thus, the framework keeps one mechanism, and a
confirmed control appears under Closed Risks with its evidence. A wildcard entry (see
`08-risk-tracking-lib.yml`) covers a control that holds for every asset.

## Why the layers stay separate

The three layers share their formula, their thresholds, and their step mechanism, but they cannot
share code. The custom engine runs before Threagile, and its output is data that Threagile renders
as given. Thus, `inject_risks.py` cannot call the Go helpers, and the binary cannot call the Python
engine. The shared constants are therefore two copies of the same logic, in two languages, and the
drift tests keep them aligned (see [Drift checks](#drift-checks)). Ultimately, a similar-looking
finding can still score differently across layers, for two reasons: (1) the rules' baselines and
rating sources differ, and (2) each layer's detection logic decides which assets a finding lands
on.

## Risk calibration

This section is the rubric that sets every rule's baseline, in all three layers. It rates the
final Likelihood and Impact a rule produces on defined reference assets, after every adjustment,
so a rating means the same thing whichever layer raises it. A baseline is the rule's target on the
restricted or important asset (profile R), since that asset takes no CIA step.

### Reference assets

Each rule is rated by the final Likelihood and Impact it produces on these assets, after every
adjustment.

| Profile | CIA rating | RAA | Exposure | Use |
|---|---|---|---|---|
| **R, reference** | restricted / important / important (rank 2, no CIA step) | 15–40 (no RAA step) | not internet-reachable | where baselines are set |
| **T, typical IL5** | confidential / critical / important | 15–40 | not internet-reachable | the main check, since most findings will show this |
| **H, high** | strictly-confidential / mission-critical / mission-critical | 40 or more | internet-reachable | must not reach Critical on most rules |
| **L, low** | internal / operational / operational | below 15 | not internet-reachable | should drop to Low or Medium severity |

### Impact anchors (final rating, profile T)

The anchors describe the final Impact on profile T, the typical IL5 asset where most findings sit.
Because profile T takes one CIA step up, a baseline set on profile R is usually one level below the
anchor that a rule's consequence matches. The rating is the typical consequence of a successful
exploit on the asset, not the worst incident on record. The worst case belongs in the rule's
`risk_assessment` ("Critical when ..."), not in its baseline.

| Impact | Anchor | Examples |
|---|---|---|
| **Very High** | Exploitation directly yields code execution, administrative or privileged control, or bulk compromise of confidential data, with no further step needed. | injection reaching an interpreter, container escape, supply-chain code that runs on load |
| **High** | Direct compromise of a meaningful part of the asset's data or function, or broad compromise that needs one further step. | IDOR or broken object authorization, stored XSS, an agent's writable tool misused |
| **Medium** | A missing or weak control whose absence enables or worsens another attack (defense in depth, detection, recovery, change control, governance), or limited direct harm. | missing WAF, missing audit logging, no kill switch, no tested rollback |
| **Low** | Hygiene, or information leakage with little standalone consequence. | verbose errors without sensitive data, model-authoring mistakes |

### Likelihood anchors (final rating, profile R)

Every rule is first classed by what its finding asserts:
- **W, weakness shown.** The model's own facts show the weakness, such as an unencrypted link, a
  writable tool, an outside caller, or a static secret on a link.
- **G, control not evidenced.** The finding means that the control cannot be seen in the model,
  because the rule fires unconditionally or on a tag that only says a feature exists.

| Likelihood | Anchor |
|---|---|
| **Very Likely** | Exploitation needs only access that the asset already exposes and public techniques, and it is routinely seen in the wild. The standard of evidence is several documented incidents, or a CAPEC or OWASP likelihood of High with widespread prevalence. |
| **Likely** | Commonly exploited when present, with documented incidents, and it needs moderate skill or one ordinary precondition. |
| **Possible** | Needs a specific precondition (insider access, a prior foothold, or a chained failure), or the evidence is mainly research and demonstrations. |
| **Unlikely** | Needs privileged access or rare conditions, with no in-the-wild evidence. |

**The G-class cap.** A control-not-evidenced finding starts at most at Likely, and one level below
the weakness it would enable, unless there is evidence that the control is commonly absent in
practice. The finding says that the control is not visible, not that the weakness was exploited.

### Severity checks (on a reference model)

Every rule runs on a reference model of profile-T assets, where most real findings sit, and the
ratings meet three checks:
1. Critical does not appear on profile T, and appears on profile H only where both axes are at
   their maximum. The rules that reach it are injection and code execution, deserialization,
   tier-0 identity, exposed admin panels, ICS and OT, and agent code execution.
2. Most G-class findings land at Medium or Elevated, not High. A G-class finding reaches High on
   profile T only for a stated reason: its impact there is Very High, or it sits at the Likely cap
   because the weakness it would enable rates Very Likely or the control is commonly absent in
   practice. A rule that fires because an interface exists (a database, web application, API, or
   pipeline), including the injection rules, is G-class. A database existing does not show a SQL
   injection, so the rule still fires on every database, but it rates the surface rather than a
   confirmed flaw.
3. Built-in and script rules that cover comparable weaknesses land within one severity level of
   each other, for example `missing-authentication` and `ai-agent-identity-privilege-abuse`.

The approved ratings for every rule are in [Appendix: Calibration
table](#appendix-calibration-table).

### Rule-specific scoring

Every rule-specific step is one level. Most rules rate the asset's own CIA, and the rules below
depart from that or take their own steps:
- **Injection rules** (cross-site scripting, SQL and NoSQL, LDAP, and search-query injection), along
  with `untrusted-deserialization` and `code-backdooring`, step on the higher of Confidentiality and
  Integrity, since they both read and alter data.
- **DevOps links** take a one-level Likelihood step down. However, SQL and NoSQL injection and SSRF
  keep their documented rule of skipping the RAA and internet steps on a DevOps link.
- **Mitigations the model can show** take a one-level Impact step down, namely a code-inspection
  platform (code backdooring), and a VPN-protected, IP-filtered, or redundant target
  (denial of service). Additionally, SSRF keeps its Medium floor inside a cloud boundary.
- **Agent rules** take Impact from the highest rating across the agent and every target it
  reaches. `ai-excessive-agency-tool-misuse` reaches through a tool server to what that server
  writes, and it suppresses the tool server's own finding only when the agent's link to it is
  writable.
- **AI rules that fire only with confidential data** take that data as the floor for the
  Confidentiality step.
- `ai-telemetry-prompt-log-leakage` takes no step for a modeled telemetry link, since its baseline
  already sits at the G-class cap.
- `cicd-pipeline-tampering-outside-repo` takes High impact rather than the Medium of a missing
  control, since a tampered pipeline ships attacker code.
- `missing-authentication` rates the target when its link carries no data.
- `unencrypted-communication` and `unencrypted-asset` step on the higher of the Confidentiality
  and Integrity of the data on the link or in the store, since each fires on either.
- Custom `ai-unexpected-code-execution` takes its isolation step only on an explicitly physical
  machine.
- The script `missing-network-micro-segmentation` steps on the highest of C, I, and A, like the
  built-in and custom segmentation rules.
- Plain datastores do not count as indirect-injection sources, since nearly every agent would then
  fire, and the model cannot tell user content from other data.
- The cleartext-credential floor does not scale with asset value, since cleartext credentials are
  a weakness at any value.
- The scoring functions treat an empty baseline, an unknown rating name, or a number passed as a
  rating as an error, so a typo fails loudly instead of rating one level low.

### Finding class in the output and the report

Every rule carries its class (the *Class* column of the appendix table) as
`finding_class`, either `weakness-shown` or `control-not-evidenced`. First, the class is set on
each built-in rule's category and each script rule's YAML in the fork, and on each entry of
`09-custom-risks-lib.yml`, which the engine passes through to the model. Second, it appears on every
finding in `risks.json` and on every category in `risk-categories.json`, which the fork writes next
to `risks.json` with each category's metadata (including `risk_assessment`) from all three layers.
Third, the report splits open risks into **Model Weaknesses** and **Control Verifications**, and
every category's details show its class. A self-check fails the run if the split does not add up
to the open-risk total.

### Drift checks

A rating or class that moves away from the appendix table fails a test:

| Layer | Check |
|---|---|
| Script rules | `pkg/risks/scripts/calibration_test.go`: every rule on profile T |
| Built-in rules | `pkg/risks/scripts/builtin_calibration_test.go`: each built-in that fires on the profile-T kitchen-sink model, by name (unit tests cover the rest) |
| Both fork layers | `pkg/risks/scripts/finding_class_test.go`: every rule's class |
| Custom engine | `core-policies/tests/test_calibration.py`: every category on profile T, its class, and the class reaching the injected model |
| Dimensions, fork | `pkg/risks/scripts/dimension_calibration_test.go`: every built-in and script rule the kitchen sink fires, on confidentiality-only, integrity-only, and availability-only profiles, so a rule stepping on the wrong dimension or rating source fails (profile T rates C and I alike, so it cannot tell) |
| Dimensions, custom | `test_calibration.py`: every custom category on the same three single-dimension profiles |
| Built-in report text | `test_calibration.py`: each built-in's `risk_assessment` in `10-threagile-builtin-risks-lib.yml` states its approved starting Likelihood and Impact |
| Report | `core-policies/tests/test_generate_report.py`: the finding-class annotation and the weaknesses and controls split |

Thus, changing a baseline, a step, or a class means changing the rule and this table together,
deliberately.

## Differences from upstream Threagile

The built-in rules come from upstream Threagile, and this framework changes eight of them:
- `sql-nosql-injection` counts an HTTP or binary link (meant for REST-based NoSQL databases) only
  into a technology with a query language, such as `database`, rather than into any datastore.
- `unencrypted-asset` fires when the stored data is rated Confidential or higher for
  confidentiality, or Critical or higher for integrity, as its detection logic states. Upstream
  required both, because a refactor (Threagile commit 565b035) inverted the condition incorrectly.
- `missing-network-segmentation` runs on the assets its gate selects. An upstream refactor had
  inverted the gate, so it ran only on the assets it should skip.
- `unguarded-access-from-internet` needs an internet-side caller, meaning an internet-facing
  external entity or out-of-scope asset. An in-scope component with `internet: true`, such as a
  gateway or firewall, does not count, since an in-scope gateway calling inward is the guarded
  path the rule asks for. The custom direct-admin waiver mirrors the same gate
  (`is_internet_side_caller()`).
- `server-side-request-forgery` skips an asset that takes in no data, meaning one with (1) no
  incoming link, and (2) no data received over an outgoing link. The weakness needs input from an
  upstream component to steer the fetch (CWE-918), and such an asset receives none. A job that
  pulls documents still counts, since the documents it reads can carry a destination. However,
  the gate reads `data_assets_received`, so a pulling job whose links list no received data
  loses the finding.
- `unchecked-deployment` skips an out-of-scope asset unless it has an outgoing link into an
  in-scope asset. A shared runner that deploys this program's builds stays, since the scan gates
  on those builds are this program's practice, while a registry or repository owned elsewhere is
  left to its owner's model. The link's usage is not read, so a deployment drawn as business
  usage still counts. Having said that, the gate reads outgoing links only, so an out-of-scope
  registry that an in-scope asset pulls from is skipped. A program whose repository, pipeline,
  and DevOps client are all out of scope and pull-based would therefore get neither this
  finding nor `missing-build-infrastructure`.
- `cluster-control-plane-audit-gap` is a built-in added by the fork, so it attaches to the shared
  runtime (the cluster) once instead of to every container. It takes the highest Likelihood across
  the cluster's containers.
- `container-baseimage-backdooring` is not part of the catalog, since the script
  `untrusted-container-image` covers backdoored base layers.

## Rule scope

Several subjects could fall to more than one rule, so each has one owner:
- **Overlapping subjects.**
  - `insufficient-audit-logging` ("Insufficient Security Event Logging (AU-2 / AU-6 Gap)") covers
    security event logging on app-tier assets, and it leaves a datastore to
    `data-store-audit-detection-gap`, which raises the same control there.
  - The built-in `missing-hardening` asks for every layer of a high-RAA asset to be hardened
    (NIST SP 800-53 CM-6 and CM-7), while `unhardened-os-missing-patch-management` asks every
    virtual machine for a hardened operating system image and automated patching (SI-2 and CM-6).
    Both can fire on one virtual machine, where they share the operating system layer. The
    evidence recorded on the operating system rule answers that layer of `missing-hardening`,
    which stays open for the layers above it.
  - The built-in `accidental-secret-leak` covers secrets in repositories and registries, and the
    built-in `unencrypted-asset` covers encryption at rest.
  - The built-in `untrusted-deserialization` reads `data_formats_accepted: serialization`, and
    the built-in `missing-waf` reads a modeled WAF.
  - Custom `malicious-file-parsing` covers archive extraction only (zip slip and decompression
    bombs, CWE-22), which the XXE and file-validation built-ins do not cover.
  - `exposed-admin-panel` covers network exposure and step-up authentication, and it leaves
    server-side role checks to `broken-function-level-authorization`.
  - Custom self-managed segmentation leaves containers to the fork's micro-segmentation rule, and
    `missing-network-micro-segmentation` does not fire on a container inside a
    `network-policy-namespace-isolation` boundary, since the model shows the control.
- **Narrow triggers.**
  - `cui-telemetry-spillage` fires only on assets that handle confidential or higher data.
  - `vulnerable-outdated-dependency` and `os-command-injection` skip external entities, and a
    `trusted-thin-client` does not count as a CDS guard.
  - Dangling DNS and the IDS blind spot fire on a public endpoint, meaning an asset with
    `internet: true` that an out-of-scope or external-entity asset calls (the IDS rule also fires
    on an open path asset). As a result, an egress-only device such as a firewall does not
    qualify.
  - CORS and CSP fire on an asset with a browser caller. The WebSocket finding fires on an
    incoming `ws` or `wss` link, and search-index abuse lands on the modeled search engine, or on
    an application tagged `feature:search-index`.
- **Findings raised once.**
  - The rogue access point and route origin validation findings are raised once per network trust
    boundary, on its edge asset where one is modeled, while segmentation stays per workload.
  - The untested IR plan, DFARS breach notification, forensic chain-of-custody, and missing PIA
    findings are program facts, so each is raised once, against the system rather than any one
    asset, and its `risk_tracking` key is the bare category id. The first three apply in a
    mission-essential model, and the PIA wherever the system processes PII, since the
    E-Government Act requires one PIA per system. Their Likelihood stays at the baseline, since no
    one asset's attractiveness or exposure changes a program fact, while Impact takes the highest
    CIA step among the assets the check covers. Containment disposition stays per asset, since
    each asset has its own.
- **Findings kept per asset.**
  - `push-instead-of-pull-deployment` rates each deployment target on its own.
  - The authorization rules (BOLA, BFLA, and BOPLA) fire per asset, since link authentication
    cannot show object-level checks either way.
  - The container rules `mutable-container-filesystem` and `dangerous-container-capabilities` fire
    per workload, since they are set per pod spec.

**Policy exceptions.** A policy-exception waiver is recorded as `risk_tracking` status `accepted`
on the finding that the waived condition raises (see `08-risk-tracking-lib.yml`). For example, a
cleartext-transit waiver is recorded on the built-in `unencrypted-communication` finding for that
link. Three waivers keep their own category, since no other rule raises their condition. First,
the local-authentication waiver covers the identity-provider bypass, while missing MFA belongs to
the built-in two-factor rule. Second, the root-container waiver covers UID 0 only, since
capabilities belong to `dangerous-container-capabilities`. Third, the direct-admin-access waiver
raises its own finding only where the built-in `unguarded-access-from-internet` does not (a
lower-value VM, or an admin path not drawn as a link), and it is otherwise recorded as accepted
on the built-in finding.

## Mission criticality

The model-level rating is `mission_criticality`, on its own four-value scale: `administrative`,
`mission-support`, `mission-essential`, and `mission-critical` (shown in reports as "Mission
Support" and so on). It is separate from the five-value scale that rates each asset's and data
asset's Integrity and Availability, which the CIA step depends on.

The rating changes no score. However, at `mission-essential` or above, the custom engine adds the
incident-response readiness checks (IR plan testing, DFARS breach notification, forensic chain of
custody, and containment disposition). The older key, `business_criticality`, is still accepted,
and its five values map onto the four: `archive` and `operational` to `administrative`,
`important` to `mission-support`, `critical` to `mission-essential`, and `mission-critical` to
`mission-critical`. The mapping keeps every existing model's findings the same, and a model that
sets both keys must give them the same value.

## Application features, requirement tailoring, and security design

The report runs in three steps: the application's features first, as "Application Features and
Scoping," then the security requirements, and then the security design that meets them, because the
features decide which requirement sections apply, and the design answers the ones that do.
Applicability works at two levels. First, a focus area's tag triggers decide whether its block of
requirements applies at all (`01-metadata-lib.yml` and `02-abuse-and-reqs-lib.yml` share the same
triggers). Second, within a block, the answers decide
which sections apply, since a block's triggers are broad. For example, the Identity block fires on
any OAuth or SAML feature, while the password requirements apply only where local passwords exist.

Tailoring is manual, and it rests on a feature checklist. Each focus area in `01-metadata-lib.yml`
has a few checklist items (31 in all), and for a new model the checklist comes first, since it
records what the application has before any tags exist. The checklist is the only intake: each
item has a fixed list of options, and an option carries the plain-language question (`ask`) to put
to whoever knows the application. An option can imply tags or native model fields, such as File
uploads implying `feature:file-upload-processing`, or an internet-facing endpoint implying
`internet: true`, and the author places each one on the asset that has the feature. The report
prints the checklist as a table, with the selected options marked and the implied tags and fields
listed.

The checklist can be filled in as a form. `docs/intake-form.html` is generated from the library by
`build_intake_form.py`, and it is one file with no external resources, so it opens from disk
without internet access. The page shows each item as a set of choices, reveals a gated item when
its gate is answered Yes, and writes the answers as the `questions:` block to paste into
`01-metadata.yml`. A test fails when the page and the library differ, so the page is rebuilt
whenever the checklist changes.

The validator checks the answers against the model in both directions (`checklist_warnings` in
`validate_model.py`). First, a selected option must show in the model: each tag it implies must be
on one of the application's own parts, and each field value in its `asset_fields` must hold on some
asset. Second, a tag or field value that an option implies must not appear on the application's own
parts while every option that implies it is unselected. A field value counts in this second
direction when an in-scope asset holds it. A tag counts in either direction when it sits on (1) an
in-scope asset, (2) a link that starts or ends on one, (3) data that such an asset or link handles,
or (4) a trust boundary or shared runtime that holds one. An out-of-scope asset's own tags do not
count, since they describe an outside party's system. Additionally, a checklist item with no answer
is reported. Each mismatch is a warning and not an error, since the answer and the model can both
be defensible, and a reviewer decides which one to change. However, the check cannot tell whether a
tag sits on the right asset, which remains a review task.

The validator also warns about a tag that is placed where no rule reads it (`inert_tag_warnings`
in `validate_model.py`). The custom engine reads a tag from an in-scope technical asset and
nowhere else. Thus, a tag such as `data:pii` on a data asset alone raises nothing. The warning
fires when one of the findings that the tag raises has no tag of its own on an in-scope asset. For
example, `data:credential` and `sec:secrets-broker` raise the same finding, so either one on an
in-scope asset is enough. A data asset may still carry such a tag as its classification, as long
as the asset that the finding concerns carries it too.

Two items are gates. "AI or machine learning use" is answered first, and when it is No, the five
other items in the Artificial Intelligence focus area are left out of the model and count as
answered with nothing selected. "Cross-domain solution use" does the same for the cross-domain
solution roles item. The validator then warns if the model carries a gated tag or technology all
the same.

Most items cover what the application's developers know. Three items are marked for the security
engineer to answer, since developers rarely know them: self-managed identity infrastructure,
self-managed hardware, and network position and ownership. Other platform and authorization facts
(such as the hosting environment and the impact level) stay outside the checklist, and so do the
tags that record topology or a policy waiver, which are placed per asset as the model is built.

The security design records how the application meets the requirements it keeps, in the
`security_design` section of `02-abuse-and-reqs.yml`, grouped by focus area. Each design element
has a name, a one-sentence description of its objective, a status (implemented, inherited, partial,
or planned), an implementation statement, and the requirement section IDs it meets. The relation
runs both ways, since one element can meet several sections and one section can be met by several
elements, so each implementation is written once rather than repeated per requirement.
`01-metadata-lib.yml` holds 30 design elements as the shared vocabulary, each with the IDs it
usually meets and the checklist selections that make it relevant. A row copies its element's name
and description as they are, so every application reads the same, and everything specific to the
application, such as its tools, settings, and evidence, goes in the implementation. An author adds
a row of their own only for an element the library lacks, again with a generic name and
description. Coverage is checked through the IDs rather than through the elements: under each focus
area, the report lists the applicable requirement sections that no element cites, and
`validate_model.py` warns about an unknown status or focus area, an ID that matches no section, and
a citation of a section marked not applicable.

This structure keeps the intent of the program's SABER framework (focus areas, and a stated
implementation for each outcome) without its outcome IDs. SABER describes what a whole system
achieves and maps to NIST SP 800-53, whereas an application threat model answers ASVS and AISVS
sections, so the design elements are named per application. An inherited element names the platform
or system control it inherits, which is where a SABER outcome can be cited.

An author tailors a section out by replacing its rows with "Not applicable: <reason>" in the
model, rather than deleting it, and the report then shows the section as not applicable with that
reason. As a result, a reviewer can see what was tailored out and why. The OWASP and NIST rows
themselves are never edited, only replaced by that note. Additionally, the report warns when an
abuse case pairs with a section marked not applicable, since the model would then state a threat
without a control.

Having said that, the decision needs judgment rather than a blanket rule. On the Confluence model,
for instance, logins federate to Entra ID, but a local break-glass account still exists, so ASVS
V6.2 (Password Security) remains in scope for that account.

## Source of truth, by topic

| Topic | Where |
|---|---|
| The custom engine's scoring | `models/central-security-repo/core-policies/inject_risks.py`: `compute_likelihood()`, `compute_impact()`, and `compute_severity()` |
| RAA | `jessestarkey/threagile`: `pkg/model/raa.go` for the formula and the technology multiplier, `pkg/types/confidentiality.go` and `pkg/types/criticality.go` for the weight tables, and `pkg/types/quantity.go` for the quantity factor |
| The custom engine's thresholds and weights | The same file: `RAA_LIKELIHOOD_THRESHOLD`, `RAA_LIKELIHOOD_LOW_THRESHOLD`, `CIA_RANK_TO_DELTA`, `STRIDE_TO_CIA_DIMENSION`, `WEIGHT`, and `SEVERITY_THRESHOLDS` |
| Custom baselines | `models/central-security-repo/libraries/09-custom-risks-lib.yml`: each entry's `baseline_likelihood` and `baseline_impact` |
| The fork's shared scoring | `jessestarkey/threagile`: `pkg/types/risk_scoring.go` for the RAA thresholds, CIA steps, and clamping, `pkg/types/model.go`'s `CalculateSeverity()` for the severity thresholds, and the likelihood and impact types for the weights |
| Built-in rules | The fork's `pkg/risks/builtin/helpers.go` for `computeLikelihood()` and the impact helpers, and each `pkg/risks/builtin/*_rule.go` for that rule's baseline, steps, and detection logic |
| Built-in report text | `models/central-security-repo/libraries/10-threagile-builtin-risks-lib.yml` |
| Script rules | The fork's `pkg/risks/scripts/*.yaml` (65 files), with the scoring functions in `pkg/risks/script/common/built-in-scoring.go` |
| The condensed, report-facing version of this document | The Risk Methodology section of `report.html.jinja` and `report.md.jinja` in `models/central-security-repo/core-policies/templates/` |

## Keeping this in sync

The drift checks enforce the calibrated ratings, classes, and dimensions (see
[Drift checks](#drift-checks)), so a change to a baseline, step, or class fails a test until the
appendix table and the matching test change with it. However, five texts describe the scoring
in prose, and they must be kept to it by hand: (1) each built-in's `RiskAssessment` in the fork,
(2) each built-in's `risk_assessment` in `10-threagile-builtin-risks-lib.yml` (which
`test_calibration.py` checks for the approved starting rating), (3) each script rule's
`risk_assessment` in the fork, (4) the threat catalog's per-rule justifications and calibration
notes, and (5) the fork's own `docs/risk-methodology.md`. That last text is a short summary of
this document for a reader of the fork, and a test in the fork holds its thresholds, impact step
table, and severity matrix to the fork's code.

Additionally, the Rule Reference (`docs/rule-reference.md`) holds the full text of every rule,
generated from library 09, library 10, and the fork's Go and script rules by
`build_rule_reference.py`. After a change to any rule's text, rerun the script.
`test_rule_reference.py` fails until the document matches. It needs the fork, which the unit-test
workflow checks out at the commit in `THREAGILE_FORK_REF`, so the reference must match the pinned
fork and not a newer one.

Finally, the rules' MITRE ATLAS citations are checked against the latest ATLAS release by
`check_atlas_citations.py`, which the `atlas-citation-check.yml` workflow runs monthly. The check
fails when (1) a cited ID was retired, (2) a cited name changed, or (3) the release adds techniques
that nobody has reviewed. After a review, update the citations, and set `ATLAS_RELEASE` in the
script and the note in the Threat Catalog to the release reviewed.

Beyond those, nothing ties this document to the code. Thus, when a threshold, weight, or the
severity matrix changes, update the number here, and update the reasoning if the change reflects
a new trade-off rather than a retuned value. A stale number is a quick fix, whereas a stale
rationale misrepresents why the methodology works the way it does. The report's Risk Methodology
section, in both report templates, should be checked at the same time, since it describes the same
logic at a shorter depth.

The shared constants also exist in two copies: `inject_risks.py` in this repository, and
`pkg/types/risk_scoring.go` with `pkg/risks/builtin/helpers.go` in the fork. Neither imports the
other, so a change to either means checking the other and this document together. The drift tests
catch a change that moves a rule's final rating, but they would not catch the two copies drifting
in a case that no test profile exercises.

## Appendix: Calibration table

Every cataloged rule, with its approved class, baseline, and final rating on profile T
(confidential / critical / important, mid RAA, not internet-reachable). *Class*: W = weakness
shown by model facts, G = control not evidenced. The reasoning for each rating is in the threat
catalog's appendix, with the rule's other justifications.

| Layer | Rule | Class | Baseline | On T |
|---|---|---|---|---|
| Built-in | `accidental-secret-leak` | G | Likely / Low | Likely / Medium → Elevated |
| Built-in | `cluster-control-plane-audit-gap` | G | Likely / Low | Likely / Medium → Elevated |
| Built-in | `code-backdooring` | W | Possible / Medium | Possible / High → Elevated |
| Built-in | `container-platform-escape` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Built-in | `cross-site-request-forgery` | G | Possible / Low | Possible / Medium → Elevated |
| Built-in | `cross-site-scripting` | G | Likely / Medium | Likely / High → High |
| Built-in | `dos-risky-access-across-trust-boundary` | W | Possible / Low | Possible / Medium → Elevated |
| Built-in | `ldap-injection` | G | Possible / Medium | Possible / High → Elevated |
| Built-in | `missing-authentication` | W | Likely / Medium | Likely / High → High |
| Built-in | `missing-authentication-second-factor` | W | Likely / Medium | Likely / High → High |
| Built-in | `missing-build-infrastructure` | G | Unlikely / Low | Unlikely / Low → Low |
| Built-in | `missing-cloud-hardening` | G | Possible / Low | Possible / Medium → Elevated |
| Built-in | `missing-file-validation` | G | Possible / Medium | Possible / High → Elevated |
| Built-in | `missing-hardening` | G | Unlikely / Low | Possible / Medium → Elevated |
| Built-in | `missing-identity-propagation` | W | Possible / Low | Possible / Medium → Elevated |
| Built-in | `missing-identity-provider-isolation` | W | Possible / Medium | Possible / High → Elevated |
| Built-in | `missing-identity-store` | G | Unlikely / Low | Unlikely / Low → Low |
| Built-in | `missing-network-segmentation` | W | Unlikely / Low | Possible / Medium → Elevated |
| Built-in | `missing-vault` | G | Possible / Low | Possible / Medium → Elevated |
| Built-in | `missing-vault-isolation` | W | Possible / Medium | Possible / High → Elevated |
| Built-in | `missing-waf` | G | Possible / Low | Possible / Medium → Elevated |
| Built-in | `mixed-targets-on-shared-runtime` | W | Unlikely / Low | Unlikely / Medium → Medium |
| Built-in | `path-traversal` | G | Likely / Medium | Likely / High → High |
| Built-in | `push-instead-of-pull-deployment` | W | Unlikely / Low | Unlikely / Medium → Medium |
| Built-in | `search-query-injection` | G | Possible / Medium | Possible / High → Elevated |
| Built-in | `server-side-request-forgery` | G | Possible / Medium | Possible / High → Elevated |
| Built-in | `service-registry-poisoning` | G | Unlikely / Medium | Unlikely / High → Medium |
| Built-in | `sql-nosql-injection` | G | Likely / High | Likely / Very High → High |
| Built-in | `unchecked-deployment` | G | Likely / Low | Likely / Medium → Elevated |
| Built-in | `unencrypted-asset` | W | Unlikely / Low | Unlikely / Medium → Medium |
| Built-in | `unencrypted-communication` | W | Possible / Medium | Possible / High → Elevated |
| Built-in | `unguarded-access-from-internet` | W | Likely / Low | Likely / Medium → Elevated |
| Built-in | `unguarded-direct-datastore-access` | W | Possible / Low | Possible / Medium → Elevated |
| Built-in | `untrusted-deserialization` | G | Possible / High | Possible / Very High → High |
| Built-in | `xml-external-entity` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-adversarial-evasion` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-agent-identity-privilege-abuse` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-cascading-agent-failures` | W | Possible / Medium | Possible / Medium → Elevated |
| Extension (script) | `ai-coding-agent-delivery-write-access` | G | Possible / High | Possible / Very High → High |
| Extension (script) | `ai-content-provenance-tampering` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-cross-context-bleed` | W | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-excessive-agency-tool-misuse` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-hidden-context-exposure` | W | Likely / Low | Likely / Medium → Elevated |
| Extension (script) | `ai-improper-output-handling` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-inference-data-reconstruction` | W | Very Likely / Low | Very Likely / Medium → High |
| Extension (script) | `ai-insecure-inter-agent-communication` | W | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-model-exfiltration` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-operational-control-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `ai-rag-corpus-poisoning` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-retrieval-resilience-gap` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Extension (script) | `ai-security-tooling-compromise` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `ai-sensitive-information-disclosure` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-shared-accelerator-isolation` | G | Unlikely / Medium | Unlikely / High → Medium |
| Extension (script) | `ai-supply-chain-compromise` | G | Possible / High | Possible / Very High → High |
| Extension (script) | `ai-synthetic-data-leakage` | W | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `ai-telemetry-prompt-log-leakage` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `ai-third-party-tool-server-trust` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-training-data-model-poisoning` | G | Unlikely / Medium | Unlikely / High → Medium |
| Extension (script) | `ai-unbounded-consumption` | W | Likely / Medium | Likely / Medium → Elevated |
| Extension (script) | `ai-unsafe-nl-data-gateway` | W | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `ai-vector-store-exposure` | G | Unlikely / Medium | Unlikely / High → Medium |
| Extension (script) | `air-ground-station-c2-link-hijack` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `air-vehicle-gps-spoofing` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `broken-function-level-authorization` | G | Likely / High | Likely / Very High → High |
| Extension (script) | `broken-object-level-authorization` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `broken-object-property-level-authorization` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `cds-data-diode-unidirectionality-gap` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `cds-guard-ruleset-bypass` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `certificate-validation-soft-fail` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `cicd-pipeline-tampering-outside-repo` | G | Unlikely / Medium | Unlikely / High → Medium |
| Extension (script) | `cui-telemetry-spillage` | G | Likely / Low | Likely / Medium → Elevated |
| Extension (script) | `dangerous-container-capabilities` | G | Possible / Medium | Possible / High → Elevated |
| Extension (script) | `data-store-audit-detection-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `dependency-confusion-internal-namespace` | G | Possible / High | Possible / Very High → High |
| Extension (script) | `endpoint-security-manager-fleet-compromise` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `hardcoded-credentials-secrets-sprawl` | W | Likely / Medium | Likely / High → High |
| Extension (script) | `ics-controller-unauthenticated-protocol` | G | Likely / High | Likely / Very High → High |
| Extension (script) | `insecure-session-management` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `insufficient-audit-logging` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `key-management-separation-of-duties-violation` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Extension (script) | `key-rotation-escrow-neglect` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Extension (script) | `key-storage-ownership-hardening-gap` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Extension (script) | `malicious-install-script-execution` | G | Likely / High | Likely / Very High → High |
| Extension (script) | `media-sanitization-procedure-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `mishandling-exceptional-conditions` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `missing-data-retention-schedule` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `missing-endpoint-security-agents` | G | Likely / Low | Likely / Medium → Elevated |
| Extension (script) | `missing-network-micro-segmentation` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `multi-tenant-data-isolation` | G | Possible / High | Possible / Very High → High |
| Extension (script) | `mutable-container-filesystem` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `network-encryptor-common-mode-failure` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `os-command-injection` | G | Likely / High | Likely / Very High → High |
| Extension (script) | `security-control-tamper-resistance-gap` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Extension (script) | `space-ground-station-rogue-uplink` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `space-vehicle-bus-segmentation-gap` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Extension (script) | `unhardened-os-missing-patch-management` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `unscanned-data-store` | G | Possible / Low | Possible / Medium → Elevated |
| Extension (script) | `untrusted-container-image` | G | Likely / Medium | Likely / High → High |
| Extension (script) | `vulnerability-scanner-credential-exposure` | G | Possible / High | Possible / Very High → High |
| Extension (script) | `vulnerable-outdated-dependency` | G | Likely / Medium | Likely / High → High |
| Organization-specific | `ai-agent-exfiltration-path` | W | Likely / High | Likely / Very High → High |
| Organization-specific | `ai-agent-memory-poisoning` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `ai-computer-use-agent-hijack` | W | Likely / High | Likely / Very High → High |
| Organization-specific | `ai-direct-prompt-injection` | W | Very Likely / Medium | Very Likely / High → High |
| Organization-specific | `ai-endpoint-assistant-overreach` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `ai-indirect-prompt-injection` | W | Very Likely / Medium | Very Likely / High → High |
| Organization-specific | `ai-labeler-overexposure` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `ai-ot-actuation-boundary-gap` | W | Possible / High | Possible / Very High → High |
| Organization-specific | `ai-overreliance-trust-exploitation` | G | Likely / Low | Likely / Medium → Elevated |
| Organization-specific | `ai-unexpected-code-execution` | W | Likely / High | Likely / Very High → High |
| Organization-specific | `ai-unvetted-agent-skills` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `air-gapped-model-package-integrity-gap` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Organization-specific | `api-abuse-enumeration-logging-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `background-job-security` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `backup-admin-privilege-separation-gap` | G | Likely / Medium | Likely / High → High |
| Organization-specific | `backup-immutability-not-enforced` | G | Likely / Medium | Likely / High → High |
| Organization-specific | `backup-integrity-recovery-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `backup-key-rotation-retention-mismatch` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `break-glass-circular-dependency-untested` | G | Unlikely / Medium | Unlikely / Medium → Medium |
| Organization-specific | `bulk-import-export-abuse` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `business-flow-abuse` | G | Likely / Medium | Likely / Medium → Elevated |
| Organization-specific | `cache-poisoning-data-persistence` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `cds-above-releasable-content-inclusion` | G | Likely / Medium | Likely / High → High |
| Organization-specific | `cds-broker-queue-injection` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `cds-high-side-broker-tampering` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `cds-low-to-high-influence` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `cds-malicious-insider-release-abuse` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Organization-specific | `cds-marking-validation-bypass` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `cds-misclassification-audit-gap` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `cds-release-authority-bypass` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `cds-transfer-interface-covert-channel` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `cds-unsafe-inbound-content` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `container-runs-as-root` | W | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `dangling-dns-subdomain-takeover` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `dataset-reidentification-risk` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `deprecated-tls-weak-ciphers` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `dfars-breach-notification-gap` | G | Unlikely / Medium | Unlikely / Medium → Medium |
| Organization-specific | `dlp-egress-blind-spot` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `dynamic-code-rce` | G | Likely / High | Likely / Very High → High |
| Organization-specific | `email-header-injection` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `eol-component-ato-boundary` | W | Likely / Medium | Likely / High → High |
| Organization-specific | `exposed-admin-panel` | G | Possible / High | Possible / Very High → High |
| Organization-specific | `fips-non-compliant-cryptography` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `forensic-chain-of-custody-gap` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `graphql-security-gaps` | G | Likely / Low | Likely / Medium → Elevated |
| Organization-specific | `improper-api-inventory-management` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `insecure-password-reset` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `malicious-file-parsing` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `media-downgrade-procedure-gap` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `missing-data-provenance-chain` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `missing-data-rights-management` | G | Likely / Low | Likely / Medium → Elevated |
| Organization-specific | `missing-pqc-migration-plan` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `missing-privacy-impact-assessment` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `missing-token-binding` | G | Likely / Medium | Likely / High → High |
| Organization-specific | `network-ids-blind-spot` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `oauth-illicit-consent-grant` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `oauth-oidc-vulnerabilities` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `overprivileged-workload-identity` | G | Likely / High | Likely / Very High → High |
| Organization-specific | `pdf-generation-injection` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `permissive-cors-framing-policy` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `policy-exception-direct-admin-access` | W | Likely / High | Likely / Very High → High |
| Organization-specific | `policy-exception-local-auth` | W | Likely / Medium | Likely / High → High |
| Organization-specific | `privileged-session-credential-disclosure` | G | Likely / High | Likely / Very High → High |
| Organization-specific | `public-api-abuse` | G | Likely / Medium | Likely / Medium → Elevated |
| Organization-specific | `recovery-objective-definition-gap` | G | Possible / Medium | Possible / Medium → Elevated |
| Organization-specific | `saml-assertion-vulnerabilities` | G | Unlikely / High | Unlikely / Very High → Elevated |
| Organization-specific | `search-index-abuse` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `self-managed-bmc-compromise` | G | Possible / High | Possible / Very High → High |
| Organization-specific | `self-managed-boot-integrity-bypass` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `self-managed-ca-template-escalation` | G | Likely / High | Likely / Very High → High |
| Organization-specific | `self-managed-directory-tier0-compromise` | G | Possible / High | Possible / Very High → High |
| Organization-specific | `self-managed-firmware-persistence-gap` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `self-managed-hybrid-sync-compromise` | G | Possible / High | Possible / Very High → High |
| Organization-specific | `self-managed-missing-rpki-route-validation` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `self-managed-network-no-segmentation` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `self-managed-rogue-ap-credential-harvesting` | G | Unlikely / Medium | Unlikely / High → Medium |
| Organization-specific | `standing-privileged-access-no-tiering` | G | Likely / High | Likely / Very High → High |
| Organization-specific | `unauthorized-marketplace-plugin` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `undocumented-containment-disposition` | G | Unlikely / Medium | Unlikely / Medium → Medium |
| Organization-specific | `undocumented-credential-blast-radius` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `ungoverned-third-party-model-api` | G | Likely / Low | Likely / Medium → Elevated |
| Organization-specific | `unsafe-api-consumption` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `unsupported-saas-backup-gap` | G | Unlikely / High | Unlikely / High → Medium |
| Organization-specific | `untested-incident-response-plan` | G | Possible / Medium | Possible / Medium → Elevated |
| Organization-specific | `untested-restoration-procedure` | G | Possible / Medium | Possible / Medium → Elevated |
| Organization-specific | `vdi-clipboard-data-exfiltration` | G | Unlikely / Low | Unlikely / Medium → Medium |
| Organization-specific | `vendor-remote-support-access-gap` | G | Possible / Medium | Possible / High → Elevated |
| Organization-specific | `webhook-signature-bypass` | G | Possible / Low | Possible / Medium → Elevated |
| Organization-specific | `websocket-security-gaps` | G | Possible / Low | Possible / Medium → Elevated |
