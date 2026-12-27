"""Arma un repo git con el PR de ejemplo: commit base + commit head."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import yaml

FIXTURE = Path(__file__).parent / "fixtures" / "pr_repo"

_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com"}


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True,
                          env={**os.environ, **_ENV}).stdout


def make_pr_repo(target: Path) -> Path:
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(FIXTURE / "base", target)
    _git(target, "init", "-q", "-b", "main")
    _git(target, "add", "-A")
    _git(target, "commit", "-qm", "base")
    shutil.copytree(FIXTURE / "head", target, dirs_exist_ok=True)
    _git(target, "add", "-A")
    _git(target, "commit", "-qm", "PR: búsqueda, exportación y reportes")
    return target


def pr_diff(repo: Path) -> str:
    return _git(repo, "diff", "--no-color", "HEAD~1", "HEAD")


def expected() -> dict:
    return yaml.safe_load((FIXTURE / "expected.yaml").read_text(encoding="utf-8"))
