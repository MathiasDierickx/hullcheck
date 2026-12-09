"""Which locked packages are only used for development or tests.

Scanners report every package in a lockfile alike, but a vulnerable test runner or
linter does not ship to users. This reads the dependency scope from the lockfiles
themselves and returns {(lockfile path, package name, version)} for packages that
only development or test code pulls in.

  package-lock.json   "dev" / "devOptional" flags (npm 7+)
  pnpm-lock.yaml      walk from each importer's runtime dependencies (v6 and v9)
  yarn.lock           walk from package.json's runtime dependencies (v1 and berry)
  Gradle lockfiles    every configuration that needs the package is a test, lint or
                      annotation-processing configuration
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "vendor", "bin", "obj", "build", "dist", ".gradle"}
GRADLE_DEV = re.compile(r"test|annotationprocessor|kapt|ksp|detekt|ktlint|lint|jacoco|spotbugs|checkstyle|pmd|"
                        r"jmh|benchmark|dev|compileonly|errorprone", re.I)


def _files(ws: Path, names: tuple[str, ...], suffix: str | None = None):
    for p in ws.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(ws).parts[:-1]):
            continue
        if p.is_file() and (p.name in names or (suffix and p.name.endswith(suffix))):
            yield p


def dev_only(ws: Path, log=lambda *_: None) -> set[tuple[str, str, str]]:
    out: set[tuple[str, str, str]] = set()
    for fn, names, suffix in ((_npm, ("package-lock.json", "npm-shrinkwrap.json"), None),
                              (_pnpm, ("pnpm-lock.yaml",), None),
                              (_yarn, ("yarn.lock",), None),
                              (_gradle, ("gradle.lockfile",), ".lockfile")):
        for p in _files(ws, names, suffix):
            rel = str(p.relative_to(ws))
            try:
                out |= {(rel, n.lower(), v) for n, v in fn(p)}
            except Exception as e:  # a lockfile we cannot read only loses this refinement
                log(f"scope: could not read {rel}: {e}")
    return out


def _npm(p: Path):
    d = json.loads(p.read_text())
    for key, meta in (d.get("packages") or {}).items():
        if key and (meta.get("dev") or meta.get("devOptional")) and meta.get("version"):
            yield meta.get("name") or key.rsplit("node_modules/", 1)[-1], meta["version"]


def _pnpm(p: Path):
    import yaml
    d = yaml.safe_load(p.read_text()) or {}
    graph = d.get("snapshots") or d.get("packages") or {}

    def key(name, ver):
        ver = str((ver or {}).get("version") if isinstance(ver, dict) else ver)
        if ver.startswith("link:"):
            return None
        return ver.lstrip("/") if ver.startswith("/") else f"{name}@{ver}"

    def split(k):  # 'a@1.0.0(peer@2)' or '@s/a@1.0.0' or v6 '/a/1.0.0'
        k = re.sub(r"\(.*$", "", k.lstrip("/"))
        if "@" in k[1:]:
            i = k.rindex("@")
            return k[:i], k[i + 1:]
        name, _, ver = k.rpartition("/")
        return name, ver

    def walk(roots):
        seen, todo = set(), [r for r in roots if r]
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            node = graph.get(k) or graph.get("/" + k) or {}
            for sec in ("dependencies", "optionalDependencies"):
                todo += [key(n, v) for n, v in (node.get(sec) or {}).items() if key(n, v)]
        return {split(k) for k in seen}

    importers = d.get("importers") or {".": d}
    prod_roots, dev_roots = [], []
    for imp in importers.values():
        for sec, bucket in (("dependencies", prod_roots), ("optionalDependencies", prod_roots),
                            ("devDependencies", dev_roots)):
            bucket += [key(n, v) for n, v in (imp.get(sec) or {}).items()]
    yield from walk(dev_roots) - walk(prod_roots)


def _yarn(p: Path):
    pkg_json = p.with_name("package.json")
    if not pkg_json.exists():
        return
    manifest = json.loads(pkg_json.read_text())
    entries: dict[str, dict] = {}   # 'name@range' -> {"name", "version", "deps"}
    cur, section = None, None
    for raw in p.read_text(errors="replace").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0 and line.endswith(":"):
            specs = [x.strip().strip('"') for x in line[:-1].split(",")]
            name = specs[0][: specs[0].index("@", 1)] if "@" in specs[0][1:] else specs[0]
            cur = {"name": name, "version": None, "deps": []}
            for sp in specs:
                entries[sp.replace("@npm:", "@")] = cur
            section = None
        elif cur is None:
            continue
        elif indent == 2 and line.endswith(":"):
            section = line[:-1]
        elif indent == 2:
            k, _, v = line.partition(" ") if not line.split(" ", 1)[0].endswith(":") else line.partition(": ")
            section = None
            if k.rstrip(":") == "version":
                cur["version"] = v.strip().strip('"')
        elif indent >= 4 and section in ("dependencies", "optionalDependencies"):
            k, _, v = line.partition(": ") if ": " in line else line.partition(" ")
            k, v = k.strip('"').rstrip(":"), v.strip().strip('"').removeprefix("npm:")
            cur["deps"].append(f"{k}@{v}")

    def walk(roots):
        seen, todo = set(), list(roots)
        while todo:
            e = entries.get(todo.pop())
            if e is None or id(e) in seen:
                continue
            seen.add(id(e))
            todo += e["deps"]
        return {(e["name"], e["version"]) for e in entries.values() if id(e) in seen and e["version"]}

    def roots(*secs):
        return [f"{n}@{v}" for sec in secs for n, v in (manifest.get(sec) or {}).items()]

    yield from walk(roots("devDependencies")) - walk(roots("dependencies", "optionalDependencies", "peerDependencies"))


def _gradle(p: Path):
    text = p.read_text(errors="replace")
    if "Gradle" not in text[:300]:
        return
    for line in text.splitlines():
        coords, _, confs = line.partition("=")
        parts = coords.split(":")
        if len(parts) != 3 or not confs.strip():
            continue
        confs = [c for c in confs.split(",") if c.strip()]
        if confs and all(GRADLE_DEV.search(c) for c in confs):
            yield f"{parts[0]}:{parts[1]}", parts[2]
