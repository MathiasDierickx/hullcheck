"""Prepare what gets scanned: only the files the repository tracks.

Scanning the raw working tree drags in node_modules, build output, nested worktrees
and other ignored files, which buries the real findings. So when the target is a git
repository we copy the tracked (and new, not-ignored) files into a scratch folder and
point the file scanners there. Git-history scanners still read the original .git.
"""
from __future__ import annotations

import fnmatch
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

# Folders whose findings are real but rarely shipped to production.
NON_PRODUCTION_PARTS = {
    "test", "tests", "__tests__", "spec", "specs", "testing", "e2e", "fixtures", "__fixtures__",
    "testdata", "mocks", "__mocks__", "example", "examples", "sample", "samples", "demo", "demos",
    "docs", "doc", "documentation", "benchmark", "benchmarks", "bench", ".agents", ".claude",
    ".devcontainer", "playground", "storybook", ".storybook", "scripts",
    "testevents", "test-events", "test_events", "test-data", "test_data", "notebooks", "poc", "seed", "seeds",
}
NON_PRODUCTION_SUFFIXES = ("tests", ".tests", ".unittests", ".integrationtests", ".specs", ".test")


def is_non_production(path: str) -> bool:
    parts = [p.lower() for p in Path(path).parts[:-1]]
    for p in parts:
        if p in NON_PRODUCTION_PARTS or p.endswith(NON_PRODUCTION_SUFFIXES):
            return True
    name = Path(path).name.lower()
    if name.endswith((".http", ".rest", ".ipynb")) or name.startswith("requirements-dev"):
        return True
    return any(t in name for t in (".test.", ".spec.", "_test.", "test_")) and not name.endswith(".json")


def is_git_repo(path: Path) -> bool:
    r = subprocess.run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
                       capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def git_info(path: Path) -> dict:
    def g(*args):
        r = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    return {
        "commit": g("rev-parse", "HEAD"),
        "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
        "remote": _strip_credentials(g("config", "--get", "remote.origin.url")),
    }


def _strip_credentials(url: str | None) -> str | None:
    if url and "@" in url and "://" in url:
        scheme, rest = url.split("://", 1)
        return f"{scheme}://{rest.split('@', 1)[1]}"
    return url


def excluded(rel: str, patterns: list[str]) -> bool:
    for pat in patterns:
        pat = pat.rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or rel.startswith(pat + "/"):
            return True
    return False


def prepare(target: Path, exclude: list[str]) -> tuple[Path, bool, int]:
    """Return (folder to scan, is that a temporary copy, number of files)."""
    if not is_git_repo(target):
        return target, False, -1
    r = subprocess.run(
        ["git", "-C", str(target), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True, check=True,
    )
    files = [f for f in r.stdout.decode("utf-8", "replace").split("\0") if f]
    ws = Path(tempfile.mkdtemp(prefix="hullcheck-ws-"))
    count = 0
    for rel in files:
        if exclude and excluded(rel, exclude):
            continue
        src = target / rel
        # Skip symlinks (could point outside the repo), submodules (directories) and
        # files deleted in the working tree.
        if src.is_symlink() or not src.is_file():
            continue
        dst = ws / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        count += 1
    expose_gradle_locks(ws)
    return ws, True, count


# Copies made only so scanners recognise a file, mapped back to the real path.
PATH_ALIASES: dict[str, str] = {}
GRADLE_LOCK_MARK = "Gradle generated file for dependency locking"


def expose_gradle_locks(ws: Path) -> None:
    """Older Gradle setups keep locks as gradle/dependency-locks/<module>.lockfile.
    Scanners only recognise files named gradle.lockfile, so a Java/Kotlin backend
    would otherwise show no dependencies at all: add a copy under that name."""
    for lock in ws.rglob("*.lockfile"):
        if lock.name == "gradle.lockfile" or not lock.is_file():
            continue
        try:
            head = lock.read_text(errors="replace")[:300]
        except OSError:
            continue
        if GRADLE_LOCK_MARK not in head:
            continue
        alias = lock.parent / lock.stem / "gradle.lockfile"
        if alias.exists():
            continue
        alias.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lock, alias)
        PATH_ALIASES[alias.relative_to(ws).as_posix()] = lock.relative_to(ws).as_posix()


def cleanup(ws: Path, temporary: bool) -> None:
    if temporary:
        shutil.rmtree(ws, ignore_errors=True)


def configure_git_safe_directory() -> None:
    """Mounted repos are owned by another uid inside containers; let git read them."""
    os.environ.setdefault("GIT_CONFIG_COUNT", "1")
    os.environ.setdefault("GIT_CONFIG_KEY_0", "safe.directory")
    os.environ.setdefault("GIT_CONFIG_VALUE_0", "*")
