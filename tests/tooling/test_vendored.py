"""scripts/vendored.py: the lock's content digests and the offline check."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "vendored.py"


def _module():
    spec = importlib.util.spec_from_file_location("vendored", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["vendored"] = module
    spec.loader.exec_module(module)
    return module


vendored = _module()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "lib" / "sub").mkdir(parents=True)
    (repo / "lib" / "a.py").write_text("x = 1\n")
    (repo / "lib" / "sub" / "b.sh").write_text("#!/bin/sh\n")
    (repo / "lib" / "sub" / "b.sh").chmod(0o755)
    _git(repo.parent, "init", "-q", str(repo))
    _git(repo, "add", "lib")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "a")
    object_id, digest = vendored.content_sha256(repo, "HEAD", "lib")
    lock = {
        "schema": vendored.LOCK_SCHEMA,
        "sources": [
            {
                "name": "lib",
                "repository": "https://example.test/lib",
                "commit": "0" * 40,
                "paths": [{"from": "lib", "to": "lib", "object": object_id, "sha256": digest}],
            }
        ],
    }
    (repo / vendored.LOCK).write_text(json.dumps(lock, indent=2) + "\n")
    _git(repo, "add", vendored.LOCK)
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "b")
    return repo


def test_listing_digest_is_the_canonical_form():
    files = [("a.py", 0o644, b"x = 1\n"), ("sub/b.sh", 0o755, b"#!/bin/sh\n")]
    assert (
        vendored.listing_sha256(files)
        == "5c95207e24142ff2c48ae76e74093c6736349b4ed79e2a6bd396bafe36057ab4"
    )
    assert vendored.listing_sha256(list(reversed(files))) == vendored.listing_sha256(files)


def test_a_tree_digest_is_its_files_listing(tmp_path):
    repo = _repo(tmp_path)
    object_id, digest = vendored.content_sha256(repo, "HEAD", "lib")
    assert object_id == _git(repo, "rev-parse", "HEAD:lib").strip()
    assert digest == vendored.listing_sha256(
        [("a.py", 0o644, b"x = 1\n"), ("sub/b.sh", 0o755, b"#!/bin/sh\n")]
    )


def test_check_passes_on_the_pinned_copy(tmp_path):
    repo = _repo(tmp_path)
    assert vendored.check(repo, "HEAD", worktree=True) == []


def test_check_refuses_an_edited_copy(tmp_path):
    repo = _repo(tmp_path)
    (repo / "lib" / "a.py").write_text("x = 2\n")
    assert vendored.check(repo, "HEAD", worktree=True) == [
        "lib: lib differs in the work tree"
    ]
    _git(repo, "add", "lib")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "c")
    assert vendored.check(repo, "HEAD", worktree=True) == [
        "lib: lib in HEAD is not the pinned copy"
    ]


def test_check_refuses_an_untracked_file_in_a_copy(tmp_path):
    repo = _repo(tmp_path)
    (repo / "lib" / "extra.py").write_text("")
    assert vendored.check(repo, "HEAD", worktree=True) == [
        "lib: lib differs in the work tree"
    ]


def test_this_repositorys_lock_checks():
    repo = SCRIPT.parents[1]
    assert vendored.check(repo, "HEAD", worktree=False) == []
