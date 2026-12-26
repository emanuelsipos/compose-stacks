#!/usr/bin/env python3
"""Validate committed KICS suppression metadata and affected paths."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EXCLUDE_DIR = ROOT / ".kics-exclude"
SIMILARITY_ID = re.compile(r"^[a-f0-9]{64}$")
QUERY_ID = re.compile(r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
FINGERPRINT = re.compile(r"^finding-v([23]):([a-f0-9]{64})$")
CONTROL_PATHS = (
    ".github/scripts/",
    ".github/workflows/",
    ".kics-exclude/",
    "kics-config.yaml",
    ".pre-commit-config.yaml",
)


def compose_paths() -> list[Path]:
    paths = []

    def walk_error(error: OSError) -> None:
        raise error

    for directory, directories, files in os.walk(ROOT, onerror=walk_error):
        directories[:] = [
            name for name in directories if name not in {".git", ".github", ".kics-exclude"}
        ]
        for name in directories:
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError(f"Unsupported Compose directory: {path.relative_to(ROOT)}")
        for name in files:
            path = Path(directory) / name
            if path.suffix not in {".yaml", ".yml"}:
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Unsupported Compose file: {path.relative_to(ROOT)}")
            paths.append(path.relative_to(ROOT))
    return sorted(paths)


def validation_errors(
    exclusions: dict[str, bytes], paths: set[Path]
) -> list[tuple[str, str, str]]:
    errors: list[tuple[str, str, str]] = []
    fingerprints: dict[str, tuple[str, str]] = {}

    for name, content in sorted(exclusions.items()):
        signature = hashlib.sha256(content).hexdigest()

        def error(message: str, related: str = "") -> None:
            errors.append((name, signature + related, message))

        lines = content.decode("utf-8").splitlines()
        if len(lines) != 4:
            error("expected exactly four metadata lines")
            continue
        if not SIMILARITY_ID.fullmatch(lines[0]):
            error("invalid similarity ID")
        if not QUERY_ID.fullmatch(lines[1]):
            error("invalid query ID")
        path = Path(lines[2])
        if path.is_absolute() or ".." in path.parts or path not in paths:
            error(f"invalid or missing Compose path {path}")
        match = FINGERPRINT.fullmatch(lines[3])
        if not match:
            error("invalid finding fingerprint")
        elif previous := fingerprints.get(match.group(0)):
            error(
                f"duplicate finding fingerprint also in {previous[0]}", previous[1]
            )
        else:
            fingerprints[match.group(0)] = (name, signature)

    return errors


def git(*args: str) -> bytes:
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True
    ).stdout


def git_snapshot(ref: str) -> tuple[dict[str, bytes], set[Path]]:
    if git("cat-file", "-t", f"{ref}:.kics-exclude").strip() != b"tree":
        raise ValueError(f"{ref}: missing exclusion directory")
    exclusions: dict[str, bytes] = {}
    paths: set[Path] = set()
    for record in git("ls-tree", "-r", "-z", "--full-tree", ref).split(b"\0"):
        if not record:
            continue
        metadata, filename = record.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        path = Path(filename.decode("utf-8"))
        exclusion = path.parts[0] == ".kics-exclude" and path.name != "README.md"
        compose = path.suffix in {".yaml", ".yml"} and not any(
            part in {".git", ".github", ".kics-exclude"} for part in path.parts
        )
        if not (exclusion or compose):
            continue
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise ValueError(f"{ref}: unsupported file mode for {path}")
        if exclusion:
            if len(path.parts) != 2:
                raise ValueError(f"{ref}: nested exclusion path {path}")
            exclusions[path.name] = git("cat-file", "blob", oid)
        if compose:
            paths.add(path)
    return exclusions, paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="Trusted PR base commit; HEAD is the merge result")
    args = parser.parse_args()
    try:
        baseline: Counter[tuple[str, str, str]] = Counter()
        if args.base is not None:
            if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", args.base):
                raise ValueError("PR base must be a full commit SHA")
            commit = git("rev-parse", "--verify", f"{args.base}^{{commit}}")
            if commit.decode("ascii").strip() != args.base:
                raise ValueError("PR base does not identify a commit")
            git("merge-base", "--is-ancestor", args.base, "HEAD")
            current = git_snapshot("HEAD")
            trusted = git_snapshot(args.base)
            trusted_errors = validation_errors(*trusted)
            controls_changed = subprocess.run(
                ["git", "diff", "--quiet", args.base, "HEAD", "--", *CONTROL_PATHS],
                cwd=ROOT, check=False, capture_output=True,
            )
            if controls_changed.returncode not in {0, 1}:
                raise ValueError("Unable to compare security controls with PR base")
            if controls_changed.returncode == 0:
                baseline = Counter(trusted_errors)
            else:
                print("Security controls changed; validating all exclusions strictly")
        else:
            if EXCLUDE_DIR.is_symlink() or not EXCLUDE_DIR.is_dir():
                raise ValueError("Missing or unsupported exclusion directory")
            exclusions = {}
            for exclusion in sorted(EXCLUDE_DIR.iterdir()):
                if exclusion.name == "README.md":
                    continue
                if exclusion.is_symlink() or not exclusion.is_file():
                    raise ValueError(f"Unsupported exclusion file: {exclusion.name}")
                exclusions[exclusion.name] = exclusion.read_bytes()
            current = exclusions, set(compose_paths())
        errors = validation_errors(*current)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"KICS exclusion validation failed: {error}", file=sys.stderr)
        return 1

    new_errors = []
    for error in errors:
        name, _, message = error
        if baseline[error]:
            baseline[error] -= 1
            warning = f"Existing KICS exclusion error on PR base: {name}: {message}"
            warning = warning.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::warning::{warning}")
        else:
            new_errors.append(f"{name}: {message}")

    if new_errors:
        print("Invalid KICS exclusions:", file=sys.stderr)
        for error in new_errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(f"Validated {len(current[0])} KICS exclusions ({len(errors)} baseline errors)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
