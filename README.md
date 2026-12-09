# Threat Modeling Framework

This repository holds a threat modeling framework for applications in an IL5 environment. Each
application is described as a Threagile model, and a CI pipeline turns that model into a Security
Design and Threat Model Report. The report states the application's features, the security
requirements they call for, the design that meets them, and the risks the analysis finds in the
architecture, each with its recorded decision.

## Layout

The repository has two parts: the shared framework, and the application models that use it.

| Path | Contents |
|---|---|
| `models/central-security-repo/libraries/` | The shared vocabulary that every model draws from: feature checklist and design elements (01), requirements and abuse cases (02), tags (03), reusable data and technical assets, boundaries, and runtimes (04 to 07), risk tracking guidance (08), custom risk categories (09), and the report text for Threagile's built-in rules (10). `00-threagile-field-reference.yml` documents every model field. |
| `models/central-security-repo/app-templates/` | Starting templates for a new model, as eight modular fragments or a single monolithic file. |
| `models/central-security-repo/core-policies/` | The pipeline code: `validate_model.py`, `inject_risks.py` (the custom risk engine), `generate_report.py` and its templates, the diagram builder, and the tests. |
| `models/modular-apps-repo/<app>/` | One folder per application, holding its eight fragments (`01-metadata.yml` to `08-risk-tracking.yml`) and an optional `logo/logo.svg`. Confluence is the reference fixture. |
| `docs/` | The risk methodology and the threat catalogue (see below). |
| `.github/workflows/` | The analysis pipeline, the custom engine's unit tests, and artifact cleanup. |

The built-in and script rules run inside a fork of Threagile (`jessestarkey/threagile`), which
the pipeline builds as a Docker image.

## Pipeline

The modular workflow (`threagile-modular.yml`) runs on every change to an application, the
framework code, or the libraries, and it can also be started by hand. It has six steps for each
application folder:
1. Validate every model's fragments (`validate_model.py`).
2. Merge the eight fragments into one model, with the run date.
3. Inject the custom risk categories that the model's tags trigger (`inject_risks.py`).
4. Run the forked Threagile analysis, which adds the built-in and script rule findings.
5. Generate the report and diagrams (`generate_report.py`).
6. Upload the output folder as the `<app>-threagile-report` artifact.

The artifact holds `report.html` (a single-page report with a severity filter, which prints as a
paged document), `report.md`, the data-flow and data-asset diagrams, and Threagile's own outputs
(`risks.json`, `risks.xlsx`, `stats.json`, and the rest). The PDF output is disabled in
`generate_report.py`, and its comment there says how to restore it.

## Adding an application

A new application starts from the modular templates. First, copy the eight files from
`app-templates/modular/` into `models/modular-apps-repo/<app>/`, dropping `-template` from each
name. Second, complete the feature checklist in `01-metadata.yml`, which decides the requirement
sections and tags that apply. Third, describe the assets, links, and boundaries, drawing on
libraries 03 to 07, and record the security design in `02-abuse-and-reqs.yml`. Finally, record
decisions on findings in `08-risk-tracking.yml` once the first report is out. The pipeline picks up
the new folder with no workflow change, and each template's header explains its fields.

## Documentation

- **`docs/risk-methodology.md`** explains how every finding is scored: attacker attractiveness,
  the Likelihood and Impact steps, severity, the calibration rubric, and requirement tailoring.
- **`docs/threat-catalogue.md`** lists every risk the framework can raise, with its trigger, its
  starting ratings, and the evidence behind them.
- **`CLAUDE.md`** is the writing style guide for all prose in this repository.

## Tests

The custom engine, the libraries, and the report have Python unit tests in
`core-policies/tests/`, which run on every change through `custom-risk-engine-tests.yml`. To run
them locally:

```
cd models/central-security-repo/core-policies
python -m unittest discover -s tests
```

The fork's rules have Go tests, including the calibration drift checks described in the risk
methodology.
