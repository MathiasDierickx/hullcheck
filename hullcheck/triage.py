"""Merge duplicates across tools, apply ignore rules, rank by real-world risk."""
from __future__ import annotations

import fnmatch
from datetime import date

from .model import Finding, SEVERITY_RANK, SEVERITIES, next_fix, version_key
from .workspace import is_non_production


def _union(a: list, b: list) -> list:
    out = list(a)
    for x in b:
        if x not in out:
            out.append(x)
    return out


def _merge_into(keep: Finding, other: Finding) -> None:
    if keep.title.endswith(keep.rule_id) and not other.title.endswith(other.rule_id):
        keep.title = other.title
    keep.sources = _union(keep.sources, other.sources)
    seen = {l.key() for l in keep.locations}
    keep.locations += [l for l in other.locations if l.key() not in seen]
    keep.aliases = sorted((keep.ids | other.ids) - {keep.rule_id})
    keep.references = _union(keep.references, other.references)[:10]
    keep.fixed_versions = sorted(set(keep.fixed_versions) | set(other.fixed_versions))
    keep.cwe = _union(keep.cwe, other.cwe)
    if SEVERITY_RANK[other.severity] > SEVERITY_RANK[keep.severity]:
        keep.severity = other.severity
    if other.category == "malware":
        keep.category = "malware"
    keep.kev = keep.kev or other.kev
    keep.kev_added = keep.kev_added or other.kev_added
    if other.epss is not None and (keep.epss is None or other.epss > keep.epss):
        keep.epss, keep.epss_percentile = other.epss, other.epss_percentile
    keep.published = min(filter(None, [keep.published, other.published]), default=None)
    if len(other.description) > len(keep.description):
        keep.description = other.description


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Same advisory for the same package version (in any lockfile) becomes one finding;
    same secret/code issue on the same line from two tools becomes one finding."""
    out: list[Finding] = []
    by_pkg: dict[tuple, list[Finding]] = {}
    by_loc: dict[tuple, Finding] = {}
    exact: dict[tuple, Finding] = {}
    for f in findings:
        # identical rule at the identical spot (e.g. zizmor: one per expression on a line)
        if f.locations and f.category not in ("dependency", "malware", "license"):
            ek = (f.rule_id, f.locations[0].path, f.locations[0].line, f.package, f.version)
            if ek in exact:
                _merge_into(exact[ek], f)
                continue
            exact[ek] = f
        if f.category in ("dependency", "malware", "license") and f.package:
            key = (f.ecosystem, f.package.lower(), f.version)
            bucket = by_pkg.setdefault(key, [])
            match = next((g for g in bucket if g.ids & f.ids), None)
            if match:
                _merge_into(match, f)
                continue
            bucket.append(f)
        elif f.category in ("secret", "code", "iac") and f.locations and f.locations[0].line:
            loc = f.locations[0]
            key = (f.category, loc.path, loc.line)
            # only merge reports of different tools; two rules of one tool are two issues
            prev = by_loc.get(key)
            if prev and not set(prev.sources) & set(f.sources):
                _merge_into(prev, f)
                continue
            by_loc.setdefault(key, f)
        out.append(f)
    # A secret gitleaks found in history that is still in the current file is the same
    # secret Trivy reports there: keep one finding.
    current = {f.locations[0].path: f for f in out if f.category == "secret" and "trivy" in f.sources and f.locations}
    merged = []
    for f in out:
        if f.category == "secret" and f.sources == ["gitleaks"] and len({l.path for l in f.locations}) == 1 \
                and f.locations[0].commit is None and f.locations[0].path in current:
            keep = current[f.locations[0].path]
            _merge_into(keep, f)
            keep.description += " Also found in git history: " + f.description
            continue
        merged.append(f)
    return merged


def group_repeats(findings: list[Finding]) -> list[Finding]:
    """One IaC or code rule broken in many places (e.g. 'Lambda not in a VPC' on 138
    functions, or 600 Python asserts) becomes one finding with all locations, split by production vs not,
    so the count reflects decisions to make rather than resources."""
    out: list[Finding] = []
    groups: dict[tuple, Finding] = {}
    for f in findings:
        if f.category not in ("iac", "code", "ci") or not f.locations:
            out.append(f)
            continue
        prod = not is_non_production(f.locations[0].path)
        key = (f.rule_id, tuple(f.sources), prod, bool(f.ignored))
        if key in groups:
            _merge_into(groups[key], f)
            continue
        groups[key] = f
        out.append(f)
    return out


def apply_ignores(findings: list[Finding], rules: list[dict], log) -> None:
    today = date.today().isoformat()
    for rule in rules:
        until = str(rule.get("until", "")) or None
        if until and until < today:
            log(f"ignore rule for {rule.get('id') or rule.get('path')} expired on {until}; no longer applied")
            rule["_expired"] = True
    active = [r for r in rules if not r.get("_expired")]
    for f in findings:
        for r in active:
            rid, pat = r.get("id"), r.get("path")
            if rid and not any(fnmatch.fnmatch(i, rid) for i in f.ids):
                continue
            if pat and not any(fnmatch.fnmatch(l.path, pat) for l in f.locations):
                continue
            if not rid and not pat:
                continue
            f.ignored = (r.get("reason") or "ignored by .hullcheck.toml") + (f" ({r['by']})" if r.get("by") else "")
            break


def mark_dev_only(findings: list[Finding], dev: set[tuple[str, str, str]]) -> None:
    """A package finding is dev-only when, in every lockfile it was found in, the
    package is only pulled in by development or test dependencies."""
    for f in findings:
        if f.category in ("dependency", "license") and f.package and f.locations:
            f.dev_only = all((l.path, f.package.lower(), f.version) in dev for l in f.locations)


def classify_noise(findings: list[Finding]) -> None:
    """Findings that are rarely worth anyone's time get a reason and are hidden by
    default (the report can show them; --all treats them as normal findings).
    Malware, known-exploited vulnerabilities and secrets in current code never count as noise."""
    for f in findings:
        f.noise = None
        if f.ignored or f.category == "malware" or f.kev:
            continue
        if f.category == "secret" and f.production and any(l.commit is None for l in f.locations):
            continue
        if f.dev_only:
            f.noise = "only used by development or test tooling, not shipped"
        elif not f.production:
            f.noise = "only in tests, examples, docs or tooling"
        elif f.severity == "info":
            f.noise = "informational"
        elif f.category == "dependency" and f.severity == "low" and (f.epss or 0) < 0.01:
            f.noise = "low severity and no sign of exploitation (EPSS < 1%)"
        elif f.category in ("ci", "iac", "license", "domain") and f.severity == "low":
            f.noise = "low-impact hardening or compliance advice"


def prioritise(findings: list[Finding]) -> None:
    base = {"critical": 70, "high": 50, "medium": 30, "low": 12, "info": 3}
    for f in findings:
        # production locations first, so the report shows the one that matters
        f.locations.sort(key=lambda l: (is_non_production(l.path), l.commit is not None, l.path))
        f.production = not f.locations or not is_non_production(f.locations[0].path)
        if f.category == "dependency":
            f.fix = next_fix(f.version, f.fixed_versions)
        p = base[f.severity]
        if f.category == "malware":
            p += 30
        if f.kev:
            p += 30
        if f.epss is not None:
            p += round(f.epss * 25)
        if f.recent:
            p += 5
        if f.category == "secret" and all(l.commit is None for l in f.locations):
            p += 5  # still in the current code
        if f.category == "dependency" and not f.fix:
            p -= 5  # nothing to upgrade to yet
        if not f.production or f.dev_only:
            p -= 25
        f.priority = max(0, min(100, p))
    classify_noise(findings)
    findings.sort(key=lambda f: (f.ignored is not None, f.noise is not None, -f.priority,
                                 -SEVERITY_RANK[f.severity], f.title))


def counts(findings: list[Finding], include_noise: bool = False) -> dict:
    """Counts of what needs attention: open findings, minus likely noise unless asked."""
    open_ = [f for f in findings if not f.ignored]
    active = [f for f in open_ if include_noise or not f.noise]
    plan = upgrade_plan(active, include_noise=True)
    return {
        "total": len(active),
        "ignored": len(findings) - len(open_),
        "noise": len(open_) - len(active),
        # decisions to make: one per package upgrade, plus every other finding
        "actions": len(plan) + sum(f.category != "dependency" for f in active),
        "by_severity": {s: sum(f.severity == s for f in active) for s in SEVERITIES},
        "by_category": {c: sum(f.category == c for f in active) for c in sorted({f.category for f in active})},
        "kev": sum(f.kev for f in active),
        "malware": sum(f.category == "malware" for f in active),
        "recent": sum(f.recent for f in active),
        "production": sum(f.production for f in active),
        "fixable": sum(bool(f.fixed_versions) for f in active if f.category == "dependency"),
    }




def upgrade_plan(findings: list[Finding], include_noise: bool = False) -> list[dict]:
    """One row per vulnerable package version: the lowest version that fixes every
    advisory we know of, how many it fixes and how bad the worst one is."""
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.ignored or (f.noise and not include_noise) or f.category != "dependency" or not f.package:
            continue
        groups.setdefault((f.ecosystem, f.package, f.version), []).append(f)
    plan = []
    for (eco, pkg, ver), fs in groups.items():
        # per advisory, the lowest fixed version above the current one; then the highest of those
        needed, unfixable = [], 0
        for f in fs:
            nf = next_fix(ver, f.fixed_versions)
            if nf:
                needed.append(nf)
            else:
                unfixable += 1
        worst = max(fs, key=lambda f: SEVERITY_RANK[f.severity])
        plan.append({
            "ecosystem": eco, "package": pkg, "version": ver,
            "upgrade_to": max(needed, key=version_key) if needed else None,
            "fixes": len(fs) - unfixable, "unfixed": unfixable,
            "worst": worst.severity, "kev": any(f.kev for f in fs),
            "priority": max(f.priority for f in fs),
            "production": any(f.production for f in fs),
            "dev_only": all(f.dev_only for f in fs),
            "locations": list(dict.fromkeys(l.path for f in sorted(fs, key=lambda f: not f.production)
                                            for l in f.locations)),
            "ids": sorted(f.rule_id for f in fs),
        })
    plan.sort(key=lambda p: (-p["priority"], -p["fixes"]))
    return plan
