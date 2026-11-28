"""Command line entry point.

    blastradius terraform plan.json
    blastradius kubernetes --base rendered/main --head rendered/pr
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import Config
from .model import Report, Severity
from .report import RENDERERS

EXIT_OK, EXIT_RISK, EXIT_ERROR = 0, 1, 2


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=sorted(RENDERERS), default="text", help="output format (default: text)")
    p.add_argument("--output", "-o", help="write the report to a file instead of stdout")
    p.add_argument("--fail-on", help="exit 1 if any finding is at or above this severity "
                                     "(info, low, medium, high, critical)")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE[:ADDRESS_GLOB]",
                   help="drop findings for a rule, optionally only on matching addresses (repeatable)")
    p.add_argument("--config", help="path to config file (default: ./.blastradius.yml if present)")
    p.add_argument("--explain", action="store_true",
                   help="add a plain-language summary written by an LLM (needs OPENAI_API_KEY)")
    p.add_argument("--model", help="model for --explain (default: $BLASTRADIUS_MODEL or built-in default)")
    p.add_argument("--title", help="heading for the markdown report")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blastradius",
        description="Find what an infrastructure change can break before you merge it.",
    )
    parser.add_argument("--version", action="version", version=f"blastradius {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    tf = sub.add_parser("terraform", help="analyze a Terraform plan (terraform show -json plan.out)")
    tf.add_argument("plan", help="plan JSON file, or - for stdin")
    _common(tf)

    k8s = sub.add_parser("kubernetes", aliases=["k8s"],
                         help="compare rendered Kubernetes manifests (base vs head)")
    k8s.add_argument("--base", required=True, help="manifests before the change: YAML file, directory, or - for stdin")
    k8s.add_argument("--head", required=True, help="manifests after the change: YAML file or directory")
    _common(k8s)
    return parser


def _read_plan(path: str) -> dict:
    text = sys.stdin.read() if path == "-" else Path(path).read_text()
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{path} is not JSON. Create it with: terraform plan -out=plan.out && "
            f"terraform show -json plan.out > plan.json"
        ) from exc


def run(args: argparse.Namespace) -> Report:
    if args.command == "terraform":
        from .terraform import analyze as analyze_tf

        return analyze_tf(_read_plan(args.plan))
    from .kubernetes import analyze as analyze_k8s
    from .kubernetes import load_manifests

    return analyze_k8s(load_manifests(args.base), load_manifests(args.head))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = Config.load(args.config)
        config.ignore.extend(args.ignore)
        threshold = Severity.parse(args.fail_on) if args.fail_on else config.fail_on
        report = config.apply(run(args))
        if args.explain and report.findings:
            from .explain import ExplainError, explain

            try:
                report.explanation = explain(report, model=args.model)
            except ExplainError as exc:
                print(f"blastradius: --explain skipped: {exc}", file=sys.stderr)
        renderer = RENDERERS[args.format]
        rendered = renderer(report, title=args.title) if args.format == "markdown" else renderer(report)
    except (OSError, ValueError) as exc:
        print(f"blastradius: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.output:
        Path(args.output).write_text(rendered)
    else:
        sys.stdout.write(rendered)
    if threshold is not None and report.exceeds(threshold):
        return EXIT_RISK
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
