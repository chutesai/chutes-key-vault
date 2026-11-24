#!/usr/bin/env python3
"""Check the copies of other repositories' files that this repository builds from.

``sources.lock.json`` pins each copy by content:

  {"schema": "chutes.vendored-sources.v1",
   "sources": [{"name", "repository", "commit",
                "paths": [{"from", "to", "object", "sha256"}]}]}

``object`` is the git tree id of a directory (or the blob id of a file): a tree id does not
depend on where the directory sits, so the copy here and the directory in the source repository
have the same id exactly when their files, modes and names are the same. ``sha256`` does not
rely on SHA-1: for a file it is the file's sha256; for a directory it is the sha256 of the
canonical listing of its files (path, mode, size and sha256 of each).

  vendored.py check [--rev REV]
      Offline: every pinned path in REV (default HEAD) has the pinned object and sha256, and the
      work tree holds the same files with nothing untracked.
  vendored.py verify --source CLONE [--name NAME] [--ref REF]
      A clone of the source repository holds the pinned objects at the pinned commit (and, with
      --ref, that commit is on REF), and this repository's HEAD holds the same.

Exit status: 0 on success, 1 when a check fails, 2 on a usage or input error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess  # nosec B404
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LOCK = "sources.lock.json"
LOCK_SCHEMA = "chutes.vendored-sources.v1"
LISTING_SCHEMA = "chutes.vendored-tree-listing.v1"
MODES = {"100644": 0o644, "100755": 0o755}
OBJECT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class LockError(ValueError):
    """A lock or repository state the check refuses."""


def git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(  # nosec B603 B607
        ["git", "-C", str(repo), *args], capture_output=True, check=False
    )
    if result.returncode != 0:
        raise LockError(
            f"git {' '.join(args[:2])} in {repo}: {result.stderr.decode().strip()}"
        )
    return result.stdout


def listing_sha256(files: list[tuple[str, int, bytes]]) -> str:
    entries = [
        {
            "path": path,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
            "mode": mode,
        }
        for path, mode, payload in sorted(files, key=lambda item: item[0])
    ]
    document = {"schema": LISTING_SCHEMA, "files": entries}
    raw = json.dumps(
        document, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True
    )
    return hashlib.sha256(raw.encode("ascii") + b"\n").hexdigest()


def load_lock(text: str) -> list[dict]:
    document = json.loads(text)
    if set(document) != {"schema", "sources"} or document["schema"] != LOCK_SCHEMA:
        raise LockError(f"{LOCK} is not {LOCK_SCHEMA}")
    for source in document["sources"]:
        if set(source) != {"name", "repository", "commit", "paths"}:
            raise LockError(f"{LOCK}: a source has the wrong fields")
        if not OBJECT_ID.fullmatch(source["commit"]):
            raise LockError(f"{source['name']}: commit must be a full commit id")
        for item in source["paths"]:
            if set(item) != {"from", "to", "object", "sha256"}:
                raise LockError(f"{source['name']}: a path entry has the wrong fields")
    return document["sources"]


def entry(repo: Path, rev: str, path: str) -> tuple[str, str, str] | None:
    """(mode, type, object) of exactly ``path`` in ``rev``, or None."""
    for record in git(repo, "ls-tree", "-z", "--full-tree", rev, "--", path).split(b"\0"):
        if record:
            meta, name = record.split(b"\t", 1)
            if name.decode() == path:
                mode, kind, object_id = meta.decode().split(" ")
                return mode, kind, object_id
    return None


def blob(repo: Path, object_id: str) -> bytes:
    return git(repo, "cat-file", "blob", object_id)


def content_sha256(repo: Path, rev: str, path: str) -> tuple[str, str]:
    """(object id, sha256) of ``path`` in ``rev``, as the lock records them."""
    found = entry(repo, rev, path)
    if found is None:
        raise LockError(f"{path} does not exist in {rev}")
    mode, kind, object_id = found
    if kind == "blob":
        if mode not in MODES:
            raise LockError(f"{path} is not a regular file (mode {mode})")
        return object_id, hashlib.sha256(blob(repo, object_id)).hexdigest()
    files = []
    for record in git(repo, "ls-tree", "-r", "-z", object_id).split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        file_mode, file_kind, file_id = meta.decode().split(" ")
        if file_kind != "blob" or file_mode not in MODES:
            raise LockError(f"{path}/{name.decode()} is not a regular file")
        files.append((name.decode(), MODES[file_mode], blob(repo, file_id)))
    return object_id, listing_sha256(files)


def check(repo: Path, rev: str, worktree: bool) -> list[str]:
    problems = []
    sources = load_lock(git(repo, "show", f"{rev}:{LOCK}").decode())
    for source in sources:
        for item in source["paths"]:
            target = item["to"]
            try:
                object_id, digest = content_sha256(repo, rev, target)
            except LockError as exc:
                problems.append(f"{source['name']}: {exc}")
                continue
            if object_id != item["object"] or digest != item["sha256"]:
                problems.append(f"{source['name']}: {target} in {rev} is not the pinned copy")
            if worktree:
                status = git(
                    repo, "status", "--porcelain", "--untracked-files=all", "--", target
                ).decode()
                if status.strip():
                    problems.append(f"{source['name']}: {target} differs in the work tree")
    return problems


def verify(repo: Path, source_clone: Path, name: str | None, ref: str | None) -> list[str]:
    problems = []
    sources = load_lock((repo / LOCK).read_text("utf-8"))
    selected = [source for source in sources if name in (None, source["name"])]
    if not selected:
        raise LockError(f"no source named {name}")
    for source in selected:
        commit = source["commit"]
        if ref is not None:
            result = subprocess.run(  # nosec B603 B607
                ["git", "-C", str(source_clone), "merge-base", "--is-ancestor", commit, ref],
                capture_output=True,
                check=False,
            )
            if result.returncode != 0:
                problems.append(f"{source['name']}: {commit} is not on {ref}")
        for item in source["paths"]:
            for where, rev, path in (
                ("the source", commit, item["from"]),
                ("HEAD", "HEAD", item["to"]),
            ):
                where_repo = source_clone if where == "the source" else repo
                try:
                    object_id, digest = content_sha256(where_repo, rev, path)
                except LockError as exc:
                    problems.append(f"{source['name']}: {where}: {exc}")
                    continue
                if (object_id, digest) != (item["object"], item["sha256"]):
                    problems.append(f"{source['name']}: {path} in {where} is not the pinned copy")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", type=Path, default=REPO)
    commands = parser.add_subparsers(dest="command", required=True)
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--rev", default="HEAD")
    check_parser.add_argument("--no-worktree", action="store_true")
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--source", type=Path, required=True)
    verify_parser.add_argument("--name")
    verify_parser.add_argument("--ref")
    arguments = parser.parse_args(argv)
    repo = arguments.repo.resolve()
    try:
        if arguments.command == "check":
            problems = check(repo, arguments.rev, not arguments.no_worktree)
        else:
            problems = verify(repo, arguments.source.resolve(), arguments.name, arguments.ref)
    except (LockError, ValueError, OSError) as exc:
        print(f"vendored: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    if not problems:
        print(f"{LOCK}: every pinned path matches")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
