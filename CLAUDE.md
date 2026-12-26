# Operating notes for this repository

These notes cover what a change must respect and how to check it. The methodology itself is in
`README.md` and `docs/risk-methodology.md`, and the writing style follows in the next section.

## Design rules

This framework has five rules that the code does not state in one place.

- The Threagile fork (`jessestarkey/threagile`, expected as a sibling checkout named `threagile`)
  reads no tags. A rule that reads a tag belongs in `09-custom-risks-lib.yml` and
  `inject_risks.py`, while a rule that reads only native model fields can be a fork script rule.
- No tag stops a finding. A control that is in place is recorded in `08-risk-tracking.yml` as
  mitigated, and the validator rejects any tag that `03-tags-lib.yml` does not document.
- The applications under `models/modular-apps-repo/` are test fixtures. Rule design follows the
  methodology and the cited standards, not what the fixtures happen to contain.
- Nothing in the analysis path needs network access, since the image and the pipeline are meant
  to run in a disconnected environment. Generated pages load no external resources.
- The output is deterministic. The same model gives the same findings, so no step in the
  pipeline calls a language model.

## Checking a change

All commands run from `models/central-security-repo/core-policies/`.

- `python -m unittest discover -s tests` runs the unit tests, which take about 90 seconds. Some
  tests read the fork and are skipped when it is not checked out.
- `python validate_model.py` validates every fixture. An error fails the pipeline, while a
  warning is for a reviewer to judge.
- `python run_local.py <app>` runs the whole pipeline for one fixture, as the workflow does, and
  needs Docker. With `--fork PATH`, it builds the image from a local fork checkout, so that a
  fork change can be tried before it is pushed. A change to a rule should be checked this way,
  and the finding count compared with the count before the change.

## Generated files

Two files under `docs/` are built by scripts, and a test fails when either is stale. Edit the
source, then rebuild.

- `docs/rule-reference.md` comes from `build_rule_reference.py`, which reads libraries 09 and 10
  and the fork.
- `docs/intake-form.html` comes from `build_intake_form.py`, which reads the feature checklist
  in `01-metadata-lib.yml` and the page template in `templates/intake.html`.

## What changes together

- A custom rule needs its entry in `09-custom-risks-lib.yml`, its branch in `inject_risks.py`,
  its rows in `tests/test_calibration.py`, any new tag in `03-tags-lib.yml`, the rule counts in
  `docs/threat-catalog.md`, and a rebuilt rule reference.
- A fork rule needs its script under `pkg/risks/scripts/` and its rows in the fork's calibration,
  dimension, and finding-class tests. In this repository it then needs the catalog counts, a
  rebuilt rule reference, and the new fork commit in `THREAGILE_FORK_REF`.
- `THREAGILE_FORK_REF` is set in both `threagile-modular.yml` and `threagile-monolithic.yml`,
  and the two values stay equal. It names a commit that is on the fork's `master`.
- A checklist item or option needs a plain-language `ask`, answers in both fixtures, the item
  counts in the tests and the methodology, and a rebuilt intake form.
- An ATLAS citation uses the ID and name from the release in `ATLAS_RELEASE`
  (`check_atlas_citations.py`), and the whole set moves to a new release together.

## Git and GitHub

- Commit and push only when asked, and work on a branch, not on `main`.
- In the fork checkout, `gh pr create` targets upstream `Threagile/threagile` by default. Always
  pass `--repo jessestarkey/threagile --base master`, and never open a pull request upstream.
- The fork's checks run on pull requests and on `master`, not on a pushed branch alone.
- Merge with a merge commit or a fast-forward wherever a commit hash is pinned, since a squash
  or a rebase creates a new hash.

# Writing style for this repository

All prose in this repository (documentation, library text that appears in reports, report
templates, and comments that explain a decision) follows the style below. It is drawn from the
maintainer's own analytical writing and adapted for technical documentation: the structure and
voice carry over, while the persuasive framing does not.

## What to keep

**Lead with the claim, then support it, then close it.** A paragraph opens with a topic sentence
that states its point plainly. The sentences after it give the evidence (the rule's gate, the
model's fields, a test result, a source), and the last sentence draws the conclusion, often
opening with "Thus," "Ultimately," "As a result," or "In the end."

**Signpost the structure.** A section that covers several items says so up front and then
walks through them in order: "This rule has three conditions. First, ... Second, ...
Third, ..." Ordinal phrasing ("The first condition relates to ...", "The second concerns
...") is preferred over bare fragments. A long section ends with a short wrap-up that ties the
items together.

**Define terms and criteria explicitly.** State exactly when something counts: "A finding
counts as a control verification when (1) the model shows the interface exists, and (2) nothing
in the model shows whether the control is in place." Inline numbered criteria, written as
(1), (2), (3), suit gates and classification rules. Say what a definition includes and what it
leaves out.

**Weigh both sides, then decide.** Where there is a trade-off, present it as "On one hand,
... On the other hand, ..." or "While X, Y," and then state the decision and the reason for
it. Do not leave a trade-off open without a conclusion.

**State limitations plainly.** After a conclusion, name its weak points in their own
paragraph, typically opening with "Having said that," or "However,". Say what the limitation
could change and what would resolve it.

**Calibrate certainty to the evidence.** Be definite when the evidence is definite ("The
results show", "This rule fires on"). Use "likely," "might," "appears to," or "suggests" only
where the evidence is genuinely mixed, and say why it is mixed.

**Use transitions at the start of sentences, followed by a comma.** The usual set is: However,
Additionally, Specifically, For example, For instance, For starters, Furthermore, Thus,
Therefore, Ultimately, Essentially, Nevertheless, Having said that, In the end, In other
words. "Namely" and "specifically" introduce the exact items after a general statement.

**Write medium-length sentences.** Aim for about 20 words, with a range from about 10 to 35,
and about four to six sentences per paragraph. Subordinate clauses often come first: "Though
the rule fires on every database, ...", "Because the gateway is in scope, ...", "While the
model shows the link, ...".

**Cite the source in parentheses.** Standards and evidence go in parentheses after the claim
they support, the way an academic citation would: "(CAPEC-115)", "(NIST SP 800-53 AC-6)",
"(ATT&CK T1190)", "(see 08-risk-tracking-lib.yml)".

**Allow a candid judgment.** When something is wrong, say so directly and concretely ("This
is noise," "This falls flat for an in-scope gateway"), then give the reason.

## What to leave out

- No persuasive framing: no "this paper argues," rhetorical questions, or literature-review
  chains. State findings and decisions directly.
- No contractions, exclamation marks, or semicolons. Split a semicolon sentence into two, or
  join the halves with "while," "whereas," or "and."
- No em dashes or " -- " asides. Use a comma, parentheses, or a new sentence. Use a colon to
  introduce a definition or a list.
- No first person in documentation. Refer to "this framework," "this rule," or "this
  document." First person is acceptable only in commit messages and review notes.
- No filler intensifiers ("crucial," "robust," "seamless," "delve") and no
  bold-label lead-ins on every paragraph. Bold is for terms being defined.

## Code comments

Comments follow the same voice, but they are shorter than documentation. A comment explains
why the code does what it does, in its current form. Specifically:

- State the decision and the reason for it. Leave the history (what was tried, what was
  removed, what an older version did) to git and the commit messages.
- Keep a comment in proportion to the code it explains. One or two sentences usually
  suffice, and a block longer than about eight lines belongs in the documentation instead,
  with the comment pointing to it.
- Do not restate what the code plainly says.

## What not to rewrite

- Text quoted from a standard stays identical to the source. This covers the OWASP
  ASVS/AISVS requirement rows in the security requirements (the `number | text | level`
  rows), NIST control statements, and CAPEC or ATT&CK names.
- Identifiers and keys: category titles used as YAML keys, rule IDs, tag names, field names,
  and abuse-case and requirement titles (the report pairs them on their control IDs).
- The "As an attacker, I want to ..., so that ..." form of abuse cases. Its structure is
  fixed, while the wording inside it follows this guide.
- Upstream Threagile text that this project has not changed, legal notices, and licenses.
  Once this project changes a piece of upstream text, the changed text follows this guide.
