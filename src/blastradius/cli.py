"""Command line entry point.

    blastradius terraform plan.json
    blastradius terraform stacks/            # every plan JSON under a directory
    blastradius kubernetes --base rendered/main --head rendered/pr
    blastradius kubernetes --kustomize k8s/overlays/prod      # renders head and base (git) itself
    blastradius kubernetes --helm charts/app --values prod.yaml
    blastradius pulumi preview.json          # pulumi preview --json > preview.json
    blastradius mcp                          # MCP server on stdio for coding agents (see mcp.py)

Subcommands live in COMMANDS. To add one, write ``add_arguments(parser)`` and
``analyze(args) -> Report`` and append a Command. ``analyze`` should set
``report.inputs = {"": <input path>}`` so SARIF output can point at the file.
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import __version__
from .config import Config
from .model import Report, Severity
from .report import RENDERERS, RenderContext

EXIT_OK, EXIT_RISK, EXIT_ERROR = 0, 1, 2


@dataclass(frozen=True)
class Command:
    name: str
    help: str
    add_arguments: Callable[[argparse.ArgumentParser], None]
    analyze: Callable[[argparse.Namespace], Report]
    aliases: tuple[str, ...] = ()


# ---------------------------------------------------------------- input paths


def display_path(path: str | Path) -> str:
    """Path as shown in reports: relative to the working directory when inside it, posix style."""
    p = Path(path)
    if p.is_absolute():
        try:
            p = p.relative_to(Path.cwd())
        except ValueError:
            return p.as_posix()
    text = p.as_posix()
    return text[2:] if text.startswith("./") else text


# ---------------------------------------------------------------- terraform

PLAN_HINT = "Create it with: terraform plan -out=plan.out && terraform show -json plan.out > plan.json"


def _parse_plan_text(text: str, name: str) -> dict:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} is not JSON. {PLAN_HINT}") from exc


def _looks_like_plan(data: object) -> bool:
    return isinstance(data, dict) and (
        "resource_changes" in data or ("format_version" in data and "planned_values" in data)
    )


def _plans_in_directory(directory: Path) -> list[tuple[Path, dict]]:
    """Every *.json below the directory that is a Terraform/OpenTofu plan; other JSON is skipped."""
    found = []
    for path in sorted(directory.rglob("*.json")):
        if any(part.startswith(".") for part in path.relative_to(directory).parts):
            continue  # .terraform/, .terragrunt-cache/, .git/ ...
        try:
            data = json.loads(path.read_text())
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if _looks_like_plan(data):
            found.append((path, data))
    return found


def _load_plans(args: list[str]) -> list[tuple[str, dict]]:
    """Resolve plan arguments (files, directories, -) to (display path, plan) pairs, in order, without duplicates."""
    plans: list[tuple[str, dict]] = []
    seen: set[Path] = set()

    def add(path: Path, data: dict) -> None:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            plans.append((display_path(path), data))

    for arg in args:
        if arg == "-":
            plans.append(("-", _parse_plan_text(sys.stdin.read(), "stdin")))
            continue
        path = Path(arg)
        if path.is_dir():
            found = _plans_in_directory(path)
            if not found:
                raise ValueError(f"no Terraform plan JSON found under {arg}. {PLAN_HINT}")
            for p, data in found:
                add(p, data)
        else:
            add(path, _parse_plan_text(path.read_text(), arg))
    return plans


def stack_labels(paths: list[str]) -> list[str]:
    """Short unique label per plan: its directory (stacks/prod), or the file path without .json when that is ambiguous."""
    dirs = [Path(p).parent.as_posix() if p != "-" else "stdin" for p in paths]
    labels = []
    for p, d in zip(paths, dirs, strict=True):
        if p == "-":
            labels.append("stdin")
        elif d not in (".", "") and dirs.count(d) == 1:
            labels.append(d)
        else:
            labels.append(p[:-5] if p.endswith(".json") else p)
    # A directory label can still collide with a file label (foo/plan.json vs foo.json): fall back to full paths.
    return [p if labels.count(label) > 1 else label for p, label in zip(paths, labels, strict=True)]


def _add_terraform(p: argparse.ArgumentParser) -> None:
    p.add_argument("plan", nargs="+", metavar="PLAN",
                   help="plan JSON (terraform/tofu show -json plan.out), a directory to search for plans, or - for stdin")


def _analyze_terraform(args: argparse.Namespace) -> Report:
    from .terraform import analyze

    plans = _load_plans(args.plan)
    if len(plans) == 1:
        path, plan = plans[0]
        report = analyze(plan)
        report.inputs = {"": path}
        return report

    return _merge("terraform", [(path, analyze(plan)) for path, plan in plans])


def _merge(source: str, parts: list[tuple[str, Report]]) -> Report:
    """One report from several inputs: addresses get a "<stack>: " prefix (see Report.inputs)."""
    merged = Report(source=source)
    for label, (path, part) in zip(stack_labels([p for p, _ in parts]), parts, strict=True):
        for item in [*part.changes, *part.findings]:
            item.address = f"{label}: {item.address}"
            item.stack = label
        merged.changes += part.changes
        merged.findings += part.findings
        merged.notes += [f"{label}: {n}" for n in part.notes]
        merged.inputs[label] = path
    return merged


# ---------------------------------------------------------------- kubernetes


def _add_kubernetes(p: argparse.ArgumentParser) -> None:
    pre = p.add_argument_group("pre-rendered manifests")
    pre.add_argument("--base", help="manifests before the change: YAML file, directory, or - for stdin")
    pre.add_argument("--head", help="manifests after the change: YAML file or directory")
    pre.add_argument("--base-live", action="store_true",
                     help="--base is a live export (argocd app manifests --source live, kubectl get -o yaml), "
                          "not rendered manifests: server defaults are not reported as changes")
    pre.add_argument("--field-manager", metavar="NAME",
                     help="with --base-live: the server-side apply field manager that applies these manifests "
                          "(argocd-controller, kustomize-controller, kubectl ...). Fields it owned in "
                          "metadata.managedFields that the manifests drop are predicted as removed. Default: "
                          "last-applied annotation if present, else the one known GitOps Apply manager")
    render = p.add_argument_group(
        "render for me (instead of --base/--head)",
        "Head is the working tree; base is the same path at --base-ref. Needs a git repository and "
        "kubectl (or kustomize) / helm on PATH. Values files are read from each side separately.")
    which = render.add_mutually_exclusive_group()
    which.add_argument("--kustomize", metavar="DIR", help="render this Kustomize directory (kubectl kustomize DIR)")
    which.add_argument("--helm", metavar="CHART_DIR", help="render this chart (helm template)")
    render.add_argument("--values", action="append", default=[], metavar="FILE",
                        help="with --helm: values file, like helm -f (repeatable)")
    render.add_argument("--set", dest="set_values", action="append", default=[], metavar="KEY=VALUE",
                        help="with --helm: value override, like helm --set (repeatable)")
    render.add_argument("--release", metavar="NAME", help="with --helm: release name (default: chart directory name)")
    render.add_argument("--namespace", metavar="NS", help="with --helm: namespace, like helm --namespace")
    render.add_argument("--base-ref", metavar="REF",
                        help="git ref to render the base from (default: origin/HEAD if it resolves, else main). "
                             "A path that does not exist there is an empty base")


def _analyze_kubernetes(args: argparse.Namespace) -> Report:
    from .kubernetes import analyze, load_manifests
    from .kubernetes.render import RenderOptions, render_pair, validate

    if args.field_manager is not None and not args.base_live:
        raise ValueError("--field-manager needs --base-live")
    opts = RenderOptions(kustomize=args.kustomize, helm=args.helm, values=args.values, sets=args.set_values,
                         release=args.release, namespace=args.namespace, base_ref=args.base_ref)
    rendering = bool(args.kustomize or args.helm)
    notes: list[str] = []
    if rendering:
        if args.base or args.head or args.base_live:
            raise ValueError("--kustomize/--helm render both sides themselves; do not combine them with "
                             "--base, --head or --base-live")
        validate(opts)
        base, head, notes = render_pair(opts)
        shown = args.helm or args.kustomize
    else:
        if args.values or args.set_values or args.release or args.namespace or args.base_ref:
            raise ValueError("--values, --set, --release, --namespace and --base-ref need --kustomize or --helm")
        if not (args.base and args.head):
            raise ValueError("pass --base and --head (pre-rendered manifests), or --kustomize DIR / --helm CHART_DIR")
        base, head = load_manifests(args.base), load_manifests(args.head)
        shown = args.head
    if args.base_live:
        from .kubernetes.live import predict

        base, head, live_notes = predict(base, head, args.field_manager)
        notes += live_notes
    report = analyze(base, head)
    report.notes += notes
    report.inputs = {"": display_path(shown)}
    return report


# ---------------------------------------------------------------- cloudformation


def _add_cloudformation(p: argparse.ArgumentParser) -> None:
    p.add_argument("changeset", help="output of `aws cloudformation describe-change-set --include-property-values` "
                                     "(works for CDK too), or - for stdin")


def _analyze_cloudformation(args: argparse.Namespace) -> Report:
    from .cloudformation import analyze, load_changeset

    report = analyze(load_changeset(args.changeset))
    report.inputs = {"": display_path(args.changeset)}
    return report


# ---------------------------------------------------------------- pulumi

PREVIEW_HINT = "Create it with: pulumi preview --json > preview.json"


def _load_previews(args: list[str]) -> list[tuple[str, object]]:
    """Resolve preview arguments (files, directories, -) to (display path, parsed JSON), in order, without duplicates."""
    from .pulumi import load_preview, looks_like_preview, parse_preview_text

    previews: list[tuple[str, object]] = []
    seen: set[Path] = set()
    for arg in args:
        if arg == "-":
            previews.append(("-", parse_preview_text(sys.stdin.read(), "stdin")))
            continue
        path = Path(arg)
        if path.is_dir():
            found = []
            for candidate in sorted([*path.rglob("*.json"), *path.rglob("*.jsonl")]):
                if any(part.startswith(".") for part in candidate.relative_to(path).parts):
                    continue  # .pulumi/, .git/ ...
                try:
                    doc = load_preview(candidate)
                except (OSError, UnicodeDecodeError, ValueError):
                    continue
                if looks_like_preview(doc):
                    found.append((candidate, doc))
            if not found:
                raise ValueError(f"no Pulumi preview JSON found under {arg}. {PREVIEW_HINT}")
        else:
            found = [(path, load_preview(path))]
        for p, doc in found:
            if p.resolve() not in seen:
                seen.add(p.resolve())
                previews.append((display_path(p), doc))
    return previews


def _add_pulumi(p: argparse.ArgumentParser) -> None:
    p.add_argument("preview", nargs="+", metavar="PREVIEW",
                   help="output of `pulumi preview --json` (or its engine events, one JSON object per line), "
                        "a directory to search for them, or - for stdin")


def _analyze_pulumi(args: argparse.Namespace) -> Report:
    from .pulumi import analyze

    previews = _load_previews(args.preview)
    if len(previews) == 1:
        path, doc = previews[0]
        report = analyze(doc)
        report.inputs = {"": path}
        return report
    return _merge("pulumi", [(path, analyze(doc)) for path, doc in previews])


COMMANDS: list[Command] = [
    Command("terraform", "analyze Terraform or OpenTofu plans (terraform show -json plan.out)",
            _add_terraform, _analyze_terraform),
    Command("kubernetes", "compare rendered Kubernetes manifests (base vs head)",
            _add_kubernetes, _analyze_kubernetes, aliases=("k8s",)),
    Command("cloudformation", "analyze a CloudFormation or CDK change set (describe-change-set JSON)",
            _add_cloudformation, _analyze_cloudformation, aliases=("cfn", "cdk")),
    Command("pulumi", "analyze Pulumi previews (pulumi preview --json)", _add_pulumi, _analyze_pulumi),
]


# ---------------------------------------------------------------- parser and main


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=sorted(RENDERERS), default="text", help="output format (default: text)")
    p.add_argument("--output", "-o", help="write the report to a file instead of stdout")
    p.add_argument("--quiet", "-q", action="store_true",
                   help="print nothing to stdout when there are no findings (--output files are still written)")
    p.add_argument("--fail-on", help="exit 1 if any finding is at or above this severity "
                                     "(info, low, medium, high, critical)")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE[:ADDRESS_GLOB]",
                   help="drop findings for a rule, optionally only on matching addresses (repeatable)")
    config = p.add_mutually_exclusive_group()
    config.add_argument("--config", help="path to config file (default: ./.blastradius.yml if present)")
    config.add_argument("--no-config", action="store_true",
                        help="do not read ./.blastradius.yml (use in CI so a pull request cannot change its own rules)")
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
    for cmd in COMMANDS:
        p = sub.add_parser(cmd.name, aliases=list(cmd.aliases), help=cmd.help)
        cmd.add_arguments(p)
        _common(p)
        p.set_defaults(analyze=cmd.analyze)
    sub.add_parser("mcp", help="run a Model Context Protocol server on stdio so coding agents can call blastradius")
    return parser


def run(args: argparse.Namespace) -> Report:
    return args.analyze(args)


def _one_line(exc: BaseException, limit: int = 200) -> str:
    text = " ".join(str(exc).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


ISSUE_HINT = f"this is a bug in blastradius {__version__}; please report it at https://github.com/minwoo1999/blastradius/issues"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "mcp":
        from .mcp import serve

        return serve()
    try:
        config = Config() if args.no_config else Config.load(args.config)
        config.ignore.extend(args.ignore)
        threshold = Severity.parse(args.fail_on) if args.fail_on else config.fail_on
        report = config.apply(run(args))
        if args.explain and report.findings:
            from .explain import ExplainError, explain

            try:
                report.explanation = explain(report, model=args.model)
            except ExplainError as exc:
                print(f"blastradius: --explain skipped: {exc}", file=sys.stderr)
        rendered = RENDERERS[args.format](report, RenderContext(title=args.title))
        if args.output:
            Path(args.output).write_text(rendered)
    except (OSError, ValueError) as exc:
        print(f"blastradius: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except yaml.YAMLError as exc:
        print(f"blastradius: error: invalid YAML: {_one_line(exc)}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # never let a crash look like "risk found" (exit 1)
        where = traceback.extract_tb(exc.__traceback__)[-1] if exc.__traceback__ else None
        loc = f" at {Path(where.filename).name}:{where.lineno}" if where else ""
        print(f"blastradius: internal error: {type(exc).__name__}{loc}: {_one_line(exc)}. {ISSUE_HINT}",
              file=sys.stderr)
        return EXIT_ERROR

    if not args.output and not (args.quiet and not report.findings):
        sys.stdout.write(rendered)
    if threshold is not None and report.exceeds(threshold):
        return EXIT_RISK
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
