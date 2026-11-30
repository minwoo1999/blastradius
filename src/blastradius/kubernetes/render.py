"""Render Kustomize overlays and Helm charts for both sides of a change, so no CI glue is needed.

Head is the working tree. Base is the same path at a git ref. The base tree is materialized with
``git read-tree`` into a throwaway index plus ``git checkout-index --prefix``: unlike ``git worktree add`` it
leaves no entry in ``.git/worktrees`` (a killed run cannot leave a dangling worktree, a read-only ``.git``
works), runs no post-checkout hook, and unlike ``git archive`` it ignores ``export-ignore`` attributes, so
every file a base overlay references is present. The repository's real index is never touched.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .loader import parse_manifests
from .objects import CLUSTER_SCOPED_KINDS, DEFAULT_NAMESPACE

DEFAULT_BASE_REFS = ("origin/HEAD", "main")
KUSTOMIZATION_FILES = ("kustomization.yaml", "kustomization.yml", "Kustomization")
TIMEOUT_SECONDS = 300


class RenderError(ValueError):
    """Rendering could not run (missing tool, bad ref, render failure). Reported like any input error: exit 2."""


@dataclass
class RenderOptions:
    kustomize: str | None = None
    helm: str | None = None
    values: list[str] = field(default_factory=list)
    sets: list[str] = field(default_factory=list)
    release: str | None = None
    namespace: str | None = None
    base_ref: str | None = None


def validate(opts: RenderOptions) -> None:
    """Cross-option checks shared by the CLI and the MCP tool."""
    if opts.kustomize and opts.helm:
        raise RenderError("--kustomize and --helm cannot be combined")
    if not (opts.kustomize or opts.helm):
        raise RenderError("nothing to render: pass --kustomize DIR or --helm CHART_DIR")
    if not opts.helm and (opts.values or opts.sets or opts.release or opts.namespace):
        raise RenderError("--values, --set, --release and --namespace only apply with --helm")


# ---------------------------------------------------------------- subprocess


def _one_line(text: str, limit: int = 240) -> str:
    s = " ".join(text.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    """Run a command (argument list, never a shell) and return stdout; failures become one-line RenderErrors."""
    label = " ".join(cmd[:2]) if cmd[0] in ("kubectl", "helm", "git") else cmd[0]
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=TIMEOUT_SECONDS, check=False)
    except FileNotFoundError:
        raise RenderError(f"{cmd[0]} not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise RenderError(f"{label} timed out after {TIMEOUT_SECONDS}s") from None
    if proc.returncode != 0:
        raise RenderError(f"{label} failed: {_one_line(proc.stderr or proc.stdout or f'exit {proc.returncode}')}")
    return proc.stdout


# ---------------------------------------------------------------- git


def _repo_root() -> Path:
    try:
        return Path(_run(["git", "rev-parse", "--show-toplevel"]).strip()).resolve()
    except RenderError as exc:
        raise RenderError("rendering the base needs a git repository (run inside one)") from exc


def _resolve_ref(repo: Path, ref: str | None) -> tuple[str, str]:
    """(name, commit sha). Default: origin/HEAD if it resolves, else main."""
    for candidate in [ref] if ref else DEFAULT_BASE_REFS:
        try:
            sha = _run(["git", "rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}"], cwd=repo).strip()
        except RenderError:
            continue
        return candidate, sha
    if ref:
        raise RenderError(f"base ref {ref!r} not found; in CI fetch it first (actions/checkout needs "
                          "fetch-depth: 0, or git fetch --depth=1 origin <sha>)")
    raise RenderError("neither origin/HEAD nor main resolves; pass --base-ref REF")


@contextmanager
def _base_tree(repo: Path, ref: str) -> Iterator[Path]:
    """The repository at ``ref`` in a temporary directory that is always removed."""
    with tempfile.TemporaryDirectory(prefix="blastradius-base-") as tmp:
        tree = Path(tmp) / "tree"
        tree.mkdir()
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(tmp) / "index")}
        _run(["git", "read-tree", ref], cwd=repo, env=env)
        _run(["git", "checkout-index", "--all", "--force", f"--prefix={tree}/"], cwd=repo, env=env)
        yield tree


def _inside(repo: Path, path: Path) -> Path | None:
    try:
        return path.resolve().relative_to(repo)
    except ValueError:
        return None


# ---------------------------------------------------------------- renderers


def _kustomize_cmd() -> list[str]:
    if shutil.which("kubectl"):
        return ["kubectl", "kustomize"]
    if shutil.which("kustomize"):
        return ["kustomize", "build"]
    raise RenderError("neither kubectl nor kustomize found on PATH")


def _has_kustomization(path: Path) -> bool:
    return any((path / name).is_file() for name in KUSTOMIZATION_FILES)


def _render_kustomize(path: Path, label: str) -> list[dict]:
    return parse_manifests(_run([*_kustomize_cmd(), str(path)]), label)


def _render_helm(chart: Path, opts: RenderOptions, release: str, values: list[Path], label: str) -> list[dict]:
    if (chart / "Chart.lock").is_file() and not (chart / "charts").exists():
        _run(["helm", "dependency", "build", str(chart)])
    cmd = ["helm", "template", release, str(chart)]
    for v in values:
        cmd += ["-f", str(v)]
    for s in opts.sets:
        cmd += ["--set", s]
    if opts.namespace:
        cmd += ["--namespace", opts.namespace]
    return in_release_namespace(parse_manifests(_run(cmd), label), opts.namespace or DEFAULT_NAMESPACE)


def in_release_namespace(docs: list[dict], namespace: str) -> list[dict]:
    """Place namespaced objects without metadata.namespace in the release namespace, as Helm does on install.

    Charts mix both spellings, and a chart (or one of its subcharts) can start writing the namespace out
    explicitly in a new version. Left alone, such an object would look deleted from "default" and created in
    the release namespace, although Helm updates it in place.
    """
    for doc in docs:
        meta = doc.get("metadata")
        if doc.get("kind") in CLUSTER_SCOPED_KINDS or not isinstance(meta, dict) or meta.get("namespace"):
            continue
        meta["namespace"] = namespace
    return docs


# ---------------------------------------------------------------- entry point


def render_pair(opts: RenderOptions) -> tuple[list[dict], list[dict], list[str]]:
    """Return (base objects, head objects, notes). A path missing at the base ref gives an empty base."""
    validate(opts)
    if opts.helm:
        if not shutil.which("helm"):
            raise RenderError("helm not found on PATH")
    else:
        _kustomize_cmd()
    repo = _repo_root()
    ref, sha = _resolve_ref(repo, opts.base_ref)
    target = Path(opts.helm or opts.kustomize or "").resolve()
    shown = opts.helm or opts.kustomize or ""
    if not target.is_dir():
        raise RenderError(f"{shown}: not a directory")
    rel = _inside(repo, target)
    if rel is None:
        raise RenderError(f"{shown} is outside the git repository ({repo}); the base cannot be rendered")

    release = opts.release or target.name
    head_values = [Path(v).resolve() for v in opts.values]
    for v in head_values:
        if not v.is_file():
            raise RenderError(f"values file not found: {v}")
    head = (_render_helm(target, opts, release, head_values, f"{shown} (head)") if opts.helm
            else _render_kustomize(target, f"{shown} (head)"))

    notes = [f"Base rendered from {ref} ({sha[:7]}), head from the working tree."]
    with _base_tree(repo, ref) as root:
        base_dir = root / rel
        exists = (base_dir / "Chart.yaml").is_file() if opts.helm else _has_kustomization(base_dir)
        if not exists:
            notes.append(f"{shown} does not exist at {ref}; every object is reported as new.")
            return [], head, notes
        if opts.helm:
            base_values = []
            for v in head_values:
                v_rel = _inside(repo, v)
                if v_rel is None:
                    base_values.append(v)        # outside the repository: same file on both sides
                elif (root / v_rel).is_file():
                    base_values.append(root / v_rel)
                else:
                    notes.append(f"values file {v_rel.as_posix()} does not exist at {ref}; skipped for the base.")
            base = _render_helm(base_dir, opts, release, base_values, f"{shown} (base)")
        else:
            base = _render_kustomize(base_dir, f"{shown} (base)")
    return base, head, notes
