"""Advisories maintainers published on their own GitHub repository.

A GitHub repository security advisory is public as soon as the maintainers publish
it, but it only reaches GitHub's reviewed Advisory Database (and from there OSV.dev,
Grype and Trivy) after GitHub reviews it, which can take weeks. This step closes
that gap: for every dependency it looks up the source repository (deps.dev), reads
the repository's published advisories (GitHub REST API) and reports those that
affect the installed version and are not already known through the other sources.

What leaves the machine: package names and versions (deps.dev) and repository
names (api.github.com). Set GITHUB_TOKEN (or GH_TOKEN) for 5000 instead of 60
GitHub requests an hour; results are cached in the cache volume.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .model import Finding, Location, norm_severity, version_key

UA = "hullcheck (open-source security scanner)"
DEPSDEV = "https://api.deps.dev/v3/systems/{system}/packages/{name}/versions/{version}"
GH_ADVISORIES = "https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100"
SOURCE = "github-repo-advisories"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

# OSV ecosystem -> (deps.dev system, purl type, GitHub advisory ecosystem)
ECOSYSTEMS = {
    "npm": ("npm", "npm", "npm"),
    "PyPI": ("pypi", "pypi", "pip"),
    "RubyGems": ("rubygems", "gem", "rubygems"),
    "crates.io": ("cargo", "cargo", "rust"),
    "Go": ("go", "golang", "go"),
    "Maven": ("maven", "maven", "maven"),
    "NuGet": ("nuget", "nuget", "nuget"),
}
REPO_MAP_TTL = 30 * 86400
ADVISORY_TTL = 6 * 3600


def _cache_dir() -> Path:
    d = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "hullcheck"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def _get(url: str, headers: dict | None = None, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def packages_from_osv(osv_json: Path) -> list[dict]:
    """Every package OSV-Scanner saw (it runs with --all-packages), with its lockfile."""
    data = _load(osv_json)
    out = []
    for res in data.get("results") or []:
        path = (res.get("source") or {}).get("path", "")
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            if pkg.get("ecosystem") in ECOSYSTEMS and pkg.get("name") and pkg.get("version"):
                out.append({"ecosystem": pkg["ecosystem"], "name": pkg["name"],
                            "version": pkg["version"], "path": path})
    return out


GITHUB_URL = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?]|$)", re.I)


def _registry_repo(system: str, name: str) -> str | None:
    """Fallback when deps.dev has no source link: the registry's own metadata."""
    q = urllib.parse.quote(name, safe="@")
    try:
        if system == "npm":
            d = _get(f"https://registry.npmjs.org/{q.replace('/', '%2F')}/latest")
            r = d.get("repository")
            urls = [r.get("url") if isinstance(r, dict) else r, d.get("homepage")]
        elif system == "rubygems":
            d = _get(f"https://rubygems.org/api/v1/gems/{q}.json")
            urls = [d.get("source_code_uri"), d.get("homepage_uri"), d.get("bug_tracker_uri")]
        elif system == "pypi":
            d = (_get(f"https://pypi.org/pypi/{q}/json").get("info") or {})
            urls = list((d.get("project_urls") or {}).values()) + [d.get("home_page")]
        else:
            return None
    except Exception:
        return None
    for u in urls:
        m = GITHUB_URL.search(u or "")
        if m:
            return f"{m.group(1)}/{m.group(2)}".lower()
    return None


def _source_repo(system: str, name: str, version: str) -> str | None:
    url = DEPSDEV.format(system=system, name=urllib.parse.quote(name, safe=""),
                         version=urllib.parse.quote(version, safe=""))
    try:
        d = _get(url)
        for rp in d.get("relatedProjects") or []:
            key = (rp.get("projectKey") or {}).get("id", "")
            if rp.get("relationType") == "SOURCE_REPO" and key.startswith("github.com/"):
                return key[len("github.com/"):].lower()
    except Exception:
        pass
    return _registry_repo(system, name)


def in_range(version: str, spec: str) -> bool:
    """GitHub range syntax. Normally comma-separated constraints that all apply
    ('>= 6.14.0, < 6.29.2'), but maintainers also list several ranges in one field
    ('< 1.1.22, >= 2.0.0 < 2.1.8'). Read it as a sequence of intervals: a new lower
    bound, or a second upper bound, starts the next interval."""
    tokens = re.findall(r"(>=|<=|>|<|=)?\s*v?([0-9][^\s,]*)", spec or "")
    if not tokens:
        return False
    intervals, cur = [], {}
    for op, ver in tokens:
        op = op or "="
        if op == "=":
            if cur:
                intervals.append(cur)
            intervals.append({"eq": ver})
            cur = {}
        elif op in (">=", ">"):
            if cur:
                intervals.append(cur)
            cur = {"lo": (op, ver)}
        else:
            if "hi" in cur:
                intervals.append(cur)
                cur = {}
            cur["hi"] = (op, ver)
    if cur:
        intervals.append(cur)
    v = version_key(version)
    for iv in intervals:
        if "eq" in iv:
            if v == version_key(iv["eq"]):
                return True
            continue
        ok = True
        if "lo" in iv:
            op, b = iv["lo"]
            ok &= v >= version_key(b) if op == ">=" else v > version_key(b)
        if "hi" in iv:
            op, b = iv["hi"]
            ok &= v <= version_key(b) if op == "<=" else v < version_key(b)
        if ok:
            return True
    return False


def scan(osv_json: Path, findings: list[Finding], target_rel, log) -> tuple[list[Finding], dict]:
    info = {"packages": 0, "repos": 0, "repos_checked": 0, "advisories": 0, "rate_limited": False}
    pkgs = packages_from_osv(osv_json)
    info["packages"] = len(pkgs)
    if not pkgs:
        return [], info
    cache = _cache_dir()
    now = time.time()

    # 1. package -> GitHub repository (deps.dev), cached for a month
    map_file = cache / "repo-map.json"
    repo_map = _load(map_file)
    todo = {}
    for p in pkgs:
        key = f"{p['ecosystem']}:{p['name']}"
        hit = repo_map.get(key)
        if not hit or now - hit.get("t", 0) > (REPO_MAP_TTL if hit.get("repo") else 86400) or hit.get("v", 0) < 2:
            todo[key] = p
    if todo:
        with ThreadPoolExecutor(16) as ex:
            repos = ex.map(lambda p: _source_repo(ECOSYSTEMS[p["ecosystem"]][0], p["name"], p["version"]),
                           todo.values())
            for key, repo in zip(todo, repos):
                repo_map[key] = {"repo": repo, "t": now, "v": 2}
        map_file.write_text(json.dumps(repo_map))

    by_repo: dict[str, list[dict]] = {}
    for p in pkgs:
        repo = (repo_map.get(f"{p['ecosystem']}:{p['name']}") or {}).get("repo")
        if repo:
            by_repo.setdefault(repo, []).append(p)
    info["repos"] = len(by_repo)

    # 2. repository -> published advisories (GitHub), cached for six hours
    adv_file = cache / "repo-advisories.json"
    adv_cache = _load(adv_file)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    stale = [r for r in by_repo if now - (adv_cache.get(r) or {}).get("t", 0) > ADVISORY_TTL]
    limited = False

    def fetch(repo):
        nonlocal limited
        if limited:
            return repo, None
        try:
            items = _get(GH_ADVISORIES.format(repo=repo), headers)
            return repo, [_slim(a) for a in items]
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                limited = True
                return repo, None
            return repo, []  # 404: repo gone or advisories not visible
        except Exception:
            return repo, None

    with ThreadPoolExecutor(8 if token else 2) as ex:
        for repo, items in ex.map(fetch, stale):
            if items is not None:
                adv_cache[repo] = {"t": now, "items": items}
    adv_file.write_text(json.dumps(adv_cache))
    info["rate_limited"] = limited
    info["repos_checked"] = sum(1 for r in by_repo if r in adv_cache)
    if limited:
        log("GitHub rate limit reached: maintainer advisories were checked for "
            f"{info['repos_checked']}/{info['repos']} repositories (set GITHUB_TOKEN for all)")

    # 3. advisories that affect an installed version and are not known yet
    known = set()
    for f in findings:
        known |= f.ids
    out: list[Finding] = []
    seen = set()
    for repo, plist in by_repo.items():
        for adv in (adv_cache.get(repo) or {}).get("items") or []:
            ids = {adv["ghsa_id"]} | ({adv["cve_id"]} if adv.get("cve_id") else set())
            if ids & known:
                continue
            for p in plist:
                gh_eco = ECOSYSTEMS[p["ecosystem"]][2]
                for v in adv["vulns"]:
                    if v["eco"] != gh_eco or v["name"].lower() != p["name"].lower():
                        continue
                    if not in_range(p["version"], v["range"]):
                        continue
                    key = (adv["ghsa_id"], p["name"], p["version"], p["path"])
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append(Finding(
                        category="dependency", rule_id=adv["ghsa_id"],
                        title=f"{p['name']} {p['version']}: {adv['summary']}",
                        severity=norm_severity(adv.get("severity")), sources=[SOURCE],
                        locations=[Location(target_rel(p["path"]))],
                        description=("Published by the maintainers on GitHub; not yet in GitHub's "
                                     "reviewed Advisory Database, so most scanners do not know it yet.\n\n"
                                     + (adv.get("description") or ""))[:4000],
                        aliases=sorted(ids - {adv["ghsa_id"]}),
                        references=[adv["url"]],
                        package=p["name"], version=p["version"],
                        ecosystem=ECOSYSTEMS[p["ecosystem"]][1],
                        fixed_versions=[x.strip() for x in (v.get("patched") or "").split(",") if x.strip()],
                        published=adv.get("published"),
                        cwe=adv.get("cwes") or [],
                    ))
    # Advisories GitHub has reviewed are in OSV.dev with checked version ranges, and the
    # scanners already matched them; the maintainers' own ranges can be broader. Keep
    # only what OSV.dev does not know.
    osv_file = cache / "osv-known.json"
    osv_known = _load(osv_file)
    ask = sorted({f.rule_id for f in out} - set(osv_known))
    with ThreadPoolExecutor(16) as ex:
        for gid, known_ in zip(ask, ex.map(_in_osv, ask)):
            if known_ is not None:
                osv_known[gid] = known_
    osv_file.write_text(json.dumps(osv_known))
    out = [f for f in out if osv_known.get(f.rule_id) is False]
    info["advisories"] = len(out)
    return out, info


def _in_osv(ghsa_id: str) -> bool | None:
    try:
        _get(OSV_VULN + ghsa_id)
        return True
    except urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception:
        return None


def _slim(a: dict) -> dict:
    """Keep only what matching and reporting need, to keep the cache small."""
    return {
        "ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "summary": a.get("summary") or "",
        "description": (a.get("description") or "")[:2000], "severity": a.get("severity"),
        "published": a.get("published_at"), "url": a.get("html_url"),
        "cwes": [c.get("cwe_id") for c in a.get("cwes") or [] if c.get("cwe_id")],
        "vulns": [{"eco": (v.get("package") or {}).get("ecosystem", ""),
                   "name": (v.get("package") or {}).get("name", ""),
                   "range": v.get("vulnerable_version_range") or "",
                   "patched": v.get("patched_versions") or ""}
                  for v in a.get("vulnerabilities") or []
                  if a.get("withdrawn_at") is None],
    }
