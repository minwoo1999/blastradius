"""pre-commit entry point.

    blastradius-pre-commit k8s [--fail-on high] FILE...
    blastradius-pre-commit terraform [--fail-on high] PLAN.json...

``k8s`` compares the staged version of each manifest with the version in
``HEAD`` and runs the Kubernetes rules on the pair. Manifests deleted in the
index are added on the base side automatically, because pre-commit never
passes deleted files to a hook. ``terraform`` runs the Terraform rules on the
staged plan JSON files as they are.

Any option not listed here (``--ignore``, ``--config``, ``--format`` ...) is
passed to ``blastradius`` unchanged. Exit codes are the CLI's: 0 clean, 1 a
finding at or above ``--fail-on``, 2 error.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

from . import cli
from .kubernetes.loader import MANIFEST_SUFFIXES

DEFAULT_FAIL_ON = "high"


def _git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], capture_output=True, check=False)


def _blob(rev: str, path: str) -> bytes | None:
    """Content of ``path`` at ``rev`` (``HEAD``, or ``""`` for the index); None when it does not exist there."""
    out = _git("show", f"{rev}:{path}")
    return out.stdout if out.returncode == 0 else None


def _staged_deletions() -> list[str]:
    out = _git("diff", "--cached", "--name-only", "--diff-filter=D", "-z")
    if out.returncode != 0:
        return []
    return [p for p in out.stdout.decode().split("\0") if p.endswith(MANIFEST_SUFFIXES)]


def _write(root: Path, rel: str, data: bytes | None) -> None:
    if data is None:
        return
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def _kubernetes(files: list[str], extra: list[str]) -> int:
    paths = sorted({f for f in files if f.endswith(MANIFEST_SUFFIXES)} | set(_staged_deletions()))
    if not paths:
        return cli.EXIT_OK
    with tempfile.TemporaryDirectory(prefix="blastradius-") as tmp:
        base, head = Path(tmp, "base"), Path(tmp, "head")
        base.mkdir()
        head.mkdir()
        for rel in paths:
            _write(base, rel, _blob("HEAD", rel))
            staged = _blob("", rel)
            _write(head, rel, staged if staged is not None else _read(rel))
        return cli.main(["kubernetes", "--base", str(base), "--head", str(head), *extra])


def _read(rel: str) -> bytes | None:
    p = Path(rel)
    return p.read_bytes() if p.is_file() else None


# CLI options that take a value; everything else that does not start with "-" is a file name.
_VALUE_OPTIONS = frozenset({"--format", "--output", "-o", "--ignore", "--config", "--model", "--title"})


def _split(tokens: list[str]) -> tuple[list[str], list[str]]:
    files: list[str] = []
    extra: list[str] = []
    it = iter(tokens)
    for tok in it:
        if tok in _VALUE_OPTIONS:
            extra += [tok, next(it, "")]
        elif tok.startswith("-"):
            extra.append(tok)
        else:
            files.append(tok)
    return files, extra


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blastradius-pre-commit",
                                     description="Run blastradius on the files pre-commit passes in.")
    parser.add_argument("mode", choices=["k8s", "kubernetes", "terraform", "tf"])
    parser.add_argument("--fail-on", default=DEFAULT_FAIL_ON,
                        help=f"block the commit at or above this severity (default: {DEFAULT_FAIL_ON})")
    args, rest = parser.parse_known_args(argv)
    files, extra = _split(rest)
    extra += ["--fail-on", args.fail_on, "--quiet"]

    if args.mode in ("k8s", "kubernetes"):
        return _kubernetes(files, extra)
    plans = [f for f in files if f.endswith(".json")]
    if not plans:
        return cli.EXIT_OK
    return cli.main(["terraform", *plans, *extra])


if __name__ == "__main__":
    sys.exit(main())
