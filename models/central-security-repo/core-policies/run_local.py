"""Runs the modular pipeline for one application on a local machine, as the workflow does.

The steps mirror threagile-modular.yml: validate, merge the eight fragments, inject the custom
risks, run the Threagile fork image, and generate the report. Docker is required. The output goes
to .local-runs/<app>/threagile/output, which git ignores.

Usage:
    python run_local.py <app> [--fork PATH] [--skip-report]

By default the fork image is built from GitHub at the commit that THREAGILE_FORK_REF pins, and it
is reused on later runs. With --fork, the image is built from a local checkout of the fork, so
that a fork change can be tried before it is pushed.
"""

import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import validate_model  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "threagile-modular.yml")
FORK_URL = "https://github.com/jessestarkey/threagile.git"
ANALYZE_FLAGS = ["--keep-diagram-source-files", "--ignore-orphaned-risk-tracking",
                 "--skip-report-pdf", "--skip-report-adoc"]
# Read from the workflow's Install Dependencies step, so that both run the same versions.
REPORT_IMAGE = "python:3.10-slim"


def run(command: list, **kwargs) -> None:
    print("+ " + " ".join(command))
    subprocess.run(command, check=True, **kwargs)


def pinned_ref() -> str:
    with open(WORKFLOW, encoding="utf-8") as f:
        return re.search(r"THREAGILE_FORK_REF:\s*([0-9a-f]{40})", f.read()).group(1)


def report_packages() -> list:
    """The pinned Python packages the workflow installs for the report, without the PDF library."""
    with open(WORKFLOW, encoding="utf-8") as f:
        line = re.search(r"pip install (pyyaml==\S+ jinja2==.*)", f.read()).group(1)
    return [p for p in line.split() if not p.startswith("weasyprint")]


def fork_image(fork: str) -> str:
    if fork:
        run(["docker", "build", "-q", "-t", "threagile-custom:local", os.path.abspath(fork)])
        return "threagile-custom:local"
    ref = pinned_ref()
    tag = f"threagile-custom:{ref[:7]}"
    if not subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode == 0:
        run(["docker", "build", "-q", "-t", tag, f"{FORK_URL}#{ref}"])
    return tag


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("app", help="folder name under models/modular-apps-repo")
    parser.add_argument("--fork", help="build the image from this local checkout of the fork")
    parser.add_argument("--skip-report", action="store_true", help="stop after Threagile runs")
    args = parser.parse_args()

    app_dir = os.path.join(validate_model.APPS_ROOT, args.app)
    errors, warnings = validate_model.validate_app(app_dir)
    for warning in warnings:
        print(f"warning: {warning}")
    if errors:
        print("\n".join(f"error: {e}" for e in errors))
        return 1

    work = os.path.join(REPO_ROOT, ".local-runs", args.app)
    shutil.rmtree(work, ignore_errors=True)
    output = os.path.join(work, "threagile", "output")
    os.makedirs(output)

    merged = {}
    for fragment in sorted(validate_model.CANONICAL_FRAGMENTS):
        with open(os.path.join(app_dir, fragment), encoding="utf-8") as f:
            validate_model.deep_merge(merged, yaml.safe_load(f) or {})
    merged["date"] = datetime.date.today().isoformat()
    with open(os.path.join(work, "merged_model.yml"), "w", encoding="utf-8") as f:
        yaml.safe_dump(merged, f, sort_keys=False, allow_unicode=True, width=1000)

    # The fork scores RAA, exposure, and ratings first, so the custom engine steps on the same
    # values.
    image = fork_image(args.fork)
    run(["docker", "run", "--rm", "-v", f"{work}:/app/work", image, "analyze-raa",
         "--model", "/app/work/merged_model.yml", "--output", "/app/work"])
    run([sys.executable, os.path.join(HERE, "inject_risks.py"), "merged_model.yml",
         "threagile_injected.yml", "raa.json"], cwd=work)
    run(["docker", "run", "--rm", "-v", f"{work}:/app/work", image, "analyze-model",
         "--model", "/app/work/threagile_injected.yml", "--output", "/app/work/threagile/output"]
        + ANALYZE_FLAGS)
    if args.skip_report:
        return 0

    logo = os.path.join("modular-apps-repo", args.app, "logo", "logo.svg")
    report = ["generate_report.py", "--model", "threagile_injected.yml", "--output-dir", "threagile/output"]
    if shutil.which("dot"):
        run([sys.executable, os.path.join(HERE, report[0])] + report[1:]
            + ["--logo", os.path.join(REPO_ROOT, "models", logo)], cwd=work)
    else:
        # The diagrams need Graphviz, so without it on this machine the report runs in a container.
        script = ("apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends "
                  "graphviz fonts-liberation fonts-freefont-ttf >/dev/null 2>&1 && pip install -q "
                  + " ".join(report_packages()) + " 2>/dev/null && cd /work && python "
                  "/models/central-security-repo/core-policies/" + " ".join(report)
                  + " --logo /models/" + logo.replace(os.sep, "/"))
        run(["docker", "run", "--rm", "-v", f"{os.path.join(REPO_ROOT, 'models')}:/models:ro",
             "-v", f"{work}:/work", REPORT_IMAGE, "sh", "-c", script])
    print(f"Report: {os.path.join(output, 'report.html')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
