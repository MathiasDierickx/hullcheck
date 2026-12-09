"""hullcheck: run every bundled scanner on a repository and write one report.

    python -m hullcheck <repo> [--out DIR] [--fail-on high] [...]
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import domains, eol, scope, intel, report, repoadvisories, scanners, triage, workspace
from .model import SEVERITY_RANK, SEVERITIES

VERSION = "0.1.0"


QUIET = False


def log(msg: str) -> None:
    if not QUIET:
        print(f"[hullcheck] {msg}", file=sys.stderr, flush=True)


def load_config(target: Path, explicit: str | None) -> dict:
    path = Path(explicit) if explicit else target / ".hullcheck.toml"
    if not path.is_file():
        return {}
    with open(path, "rb") as fh:
        cfg = tomllib.load(fh)
    log(f"config: {path}")
    return cfg


def repo_name(target: Path, is_git: bool) -> str:
    """In Docker the folder is always /src, so prefer the remote's repository name."""
    if is_git:
        remote = workspace.git_info(target).get("remote") or ""
        name = remote.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1].removesuffix(".git")
        if name:
            return name
    return target.name


def finish_output(target: Path, out: Path, is_git: bool) -> None:
    """Keep the user's repo tidy: hand the report to the repo owner (we run as root in
    Docker) and keep it out of `git status` without touching tracked files."""
    try:
        if is_git and out.is_relative_to(target):
            exclude = target / ".git" / "info" / "exclude"
            rel = "/" + out.relative_to(target).as_posix() + "/"
            if exclude.parent.is_dir() and rel not in (exclude.read_text() if exclude.exists() else ""):
                with open(exclude, "a") as fh:
                    fh.write(f"\n# hullcheck reports\n{rel}\n")
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            st = target.stat()
            if st.st_uid != 0:
                for p in [out, *out.rglob("*")]:
                    os.lchown(p, st.st_uid, st.st_gid)
    except OSError:
        pass  # read-only mount or no permission: the report is still there


def print_summary(meta: dict, findings, files: dict) -> None:
    c = meta["counts"]
    tty = sys.stdout.isatty()
    color = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[34m", "info": "\033[2m"}
    paint = (lambda s, t: f"{color[s]}{t}\033[0m") if tty else (lambda s, t: t)
    print()
    print(f"hullcheck · {meta['target']['name']} · {c['total']} findings to act on, "
          f"{c['actions']} decisions (an upgrade fixes all advisories of a package at once)")
    print("  " + "   ".join(paint(s, f"{c['by_severity'][s]} {s}") for s in SEVERITIES))
    extras = [f"{c['kev']} known exploited" if c["kev"] else "", f"{c['malware']} malicious packages" if c["malware"] else "",
              f"{c['recent']} disclosed in the last {meta['settings']['recent_days']} days" if c["recent"] else ""]
    if any(extras):
        print("  " + " · ".join(e for e in extras if e))
    # Fix first: one line per package upgrade, plus the most urgent other findings.
    items = []
    for p in meta.get("upgrade_plan", []):
        if p["production"] and not p["dev_only"]:
            fix = f"upgrade to {p['upgrade_to']}" if p["upgrade_to"] else "no fixed version yet"
            items.append((p["priority"], p["worst"],
                          f"{p['package']} {p['version']}: {p['fixes'] + p['unfixed']} advisories, {fix}"
                          + (" [KNOWN EXPLOITED]" if p["kev"] else ""), p["locations"][0] if p["locations"] else ""))
    grouped: dict[tuple, list] = {}
    for f in findings:
        if f.ignored or f.noise or f.category == "dependency":
            continue
        grouped.setdefault((f.severity, f.title), []).append(f)
    for (sev, title), fs in grouped.items():
        f = fs[0]
        loc = (f.locations[0].path + (f":{f.locations[0].line}" if f.locations[0].line else "")) if f.locations else ""
        if len(fs) > 1:
            loc += f"  (+{len(fs) - 1} more)"
        items.append((max(x.priority for x in fs), sev, title, loc))
    items.sort(key=lambda i: -i[0])
    if items:
        print("\nFix first:")
        for _, sev, title, loc in items[:10]:
            print(f"  {paint(sev, f'{sev:8}')} {title[:90]}\n           {loc}")
    if c["noise"]:
        print(f"\n(+{c['noise']} likely noise hidden: dev-only packages, test code, low-impact advice; "
              f"see the report or use --all)")
    shown = os.environ.get("HULLCHECK_HOST_OUT") or files["report.html"]
    target = Path(meta["target"]["path"])
    if not os.environ.get("HULLCHECK_HOST_OUT") and Path(shown).is_relative_to(target):
        shown = "./" + Path(shown).relative_to(target).as_posix()
    print(f"\nFull report: {shown}\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hullcheck", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", default=".", help="repository folder (default: .)")
    ap.add_argument("--out", default=None, help="report folder (default: <target>/.hullcheck)")
    ap.add_argument("--quiet", action="store_true", help="no progress lines, only the summary")
    ap.add_argument("--config", help="config file (default: <target>/.hullcheck.toml)")
    ap.add_argument("--fail-on", choices=[*SEVERITIES, "none"], help="exit 1 when an open finding is at least this severe")
    ap.add_argument("--fail-on-production-only", action="store_true", help="only production findings count for --fail-on")
    ap.add_argument("--all", action="store_true",
                    help="show and count likely noise too (dev-only packages, test code, low-impact advice)")
    ap.add_argument("--recent-days", type=int, help="advisories newer than this are flagged 'new' (default 30)")
    ap.add_argument("--only", help="comma-separated scanners to run")
    ap.add_argument("--skip", help="comma-separated scanners to skip")
    ap.add_argument("--no-history", action="store_true", help="do not scan git history for secrets")
    ap.add_argument("--offline", action="store_true", help="no network: cached databases only, no threat intel")
    ap.add_argument("--sast-rules", action="append", help="extra Opengrep/Semgrep rule file or folder (repeatable)")
    ap.add_argument("--exclude", action="append", default=[], help="glob of paths to leave out (repeatable)")
    dg = ap.add_argument_group("domain scan (only scan domains you own or may test)")
    dg.add_argument("--domain", action="append", default=[],
                    help="also scan this domain: DNS and e-mail security, TLS, HTTP headers, exposures, "
                         "subdomain takeover and known web CVEs (repeatable)")
    dg.add_argument("--domain-only", action="store_true", help="scan only the domains, not a repository")
    dg.add_argument("--no-subdomains", action="store_true", help="do not look up subdomains (passive sources)")
    dg.add_argument("--max-hosts", type=int, default=25, help="most web hosts to test per run (default 25)")
    dg.add_argument("--no-tls", action="store_true", help="skip the (slow) testssl.sh TLS check")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args(argv)
    global QUIET
    QUIET = a.quiet

    target = Path(a.target).resolve()
    if not target.is_dir():
        ap.error(f"{target} is not a folder")
    cfg = load_config(target, a.config)
    scfg = cfg.get("scan", {})
    a.domain = [d.strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
                for d in [*a.domain, *scfg.get("domains", [])] if d.strip()]
    # `docker run … --domain x` without a mounted repository: nothing to scan in /src.
    repo_scan = not a.domain_only and not (a.domain and not any(target.iterdir()))
    fail_on = a.fail_on or scfg.get("fail_on", "none")
    recent_days = a.recent_days or int(scfg.get("recent_days", 30))
    exclude = [*scfg.get("exclude", []), *a.exclude, ".hullcheck", ".hullcheck/**"]
    out = Path(a.out or scfg.get("out") or target / ".hullcheck").resolve()
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)

    workspace.configure_git_safe_directory()
    t0 = time.time()
    is_git = workspace.is_git_repo(target)
    ws, temp, nfiles = workspace.prepare(target, exclude)
    log(f"scanning {target} ({'git: tracked files only, ' + str(nfiles) + ' files' if is_git else 'plain folder'})")

    ctx = scanners.Context(
        target=target, workspace=ws, raw=raw, is_git=is_git,
        sast_configs=[os.environ.get("HULLCHECK_RULES", "rules"), *scfg.get("sast_rules", []), *(a.sast_rules or [])],
        history=not (a.no_history or scfg.get("history") is False),
        offline=a.offline,
        timeout=int(scfg.get("timeout", 1800)),
    )
    chosen = scanners.ALL
    only = set((a.only or ",".join(scfg.get("only", []))).split(",")) - {""}
    skip = set((a.skip or ",".join(scfg.get("skip", []))).split(",")) - {""}
    chosen = [s for s in chosen if (not only or s.name in only) and s.name not in skip] if repo_scan else []

    try:
        with ThreadPoolExecutor(max_workers=len(chosen) or 1) as pool:
            futures = {pool.submit(scanners.run_one, s, ctx): s for s in chosen}
            results = []
            for fut in futures:
                r = fut.result()
                results.append(r)
                log(f"{r.name:12} {r.status:7} {r.seconds:>6}s  {r.detail[:200]}")
        # Steps that need the scanners' output and the workspace.
        post_findings, repo_info = [], None
        dev = scope.dev_only(ws, log) if repo_scan else set()
        rel = lambda p: scanners.Scanner.rel(None, ctx, p)  # noqa: E731
        osv_json = raw / "osv-scanner.json"
        osv_ok = any(r.name == "osv-scanner" and r.status == "ok" for r in results)
        if not a.offline and repo_scan:
            if osv_ok:
                t1 = time.time()
                extra, repo_info = repoadvisories.scan(osv_json, [f for r in results for f in r.findings], rel, log)
                post_findings += extra
                log(f"{'maintainers':12} {len(extra)} advisories not yet in the public databases "
                    f"({repo_info['repos_checked']}/{repo_info['repos']} repositories, {round(time.time() - t1)}s)")
            t1 = time.time()
            extra = eol.scan(ws, osv_json if osv_ok else None, rel, log)
            post_findings += extra
            log(f"{'end-of-life':12} {len(extra)} end-of-life runtimes or frameworks ({round(time.time() - t1)}s)")
        domain_info = None
        if a.domain:
            t1 = time.time()
            log(f"domains: scanning {', '.join(a.domain)} (only scan domains you own or may test)")
            dres, domain_info = domains.scan(a.domain, raw, a, log)
            for r in dres:
                log(f"{r.name:12} {r.status:7} {r.seconds:>6}s  {r.detail[:200]}")
            results += dres
    finally:
        workspace.cleanup(ws, temp)

    findings = [f for r in results for f in r.findings] + post_findings
    for f in findings:
        for loc in f.locations:
            loc.path = workspace.PATH_ALIASES.get(loc.path, loc.path)
    raw_count = len(findings)
    intel_info = {"kev_catalog": None, "kev_count": 0}
    if not a.offline:
        intel_info = intel.enrich(findings, recent_days, log)
    intel_info["maintainer_advisories"] = repo_info
    intel_info["domains"] = domain_info
    findings = triage.dedupe(findings)
    triage.apply_ignores(findings, cfg.get("ignore", []), log)
    findings = triage.group_repeats(findings)
    triage.mark_dev_only(findings, {(workspace.PATH_ALIASES.get(p, p), n, v) for p, n, v in dev})
    triage.prioritise(findings)
    if a.all:
        for f in findings:
            f.noise = None
    counts = triage.counts(findings)

    meta = {
        "tool": "hullcheck", "version": VERSION,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "duration_s": round(time.time() - t0),
        "target": {"name": os.environ.get("HULLCHECK_NAME") or (repo_name(target, is_git) if repo_scan else ", ".join(a.domain)), "files": nfiles, "path": str(target),
                   "git": workspace.git_info(target) if is_git else None},
        "settings": {"fail_on": fail_on, "recent_days": recent_days, "offline": a.offline,
                     "history": ctx.history, "sast_rules": ctx.sast_configs, "exclude": exclude},
        "tools": [{"name": r.name, "version": r.version, "status": r.status, "detail": r.detail,
                   "seconds": r.seconds, "purpose": getattr(r, "purpose", "") or next((s.purpose for s in scanners.ALL if s.name == r.name), "")}
                  for r in sorted(results, key=lambda r: r.name)],
        "intel": intel_info,
        "counts": {**counts, "raw_before_dedupe": raw_count},
        "upgrade_plan": triage.upgrade_plan(findings),
    }
    files = report.write_all(out, meta, findings)

    finish_output(target, out, is_git)
    print_summary(meta, findings, files)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(Path(files["summary.md"]).read_text())

    sev = " ".join(f"{counts['by_severity'][s]} {s}" for s in SEVERITIES)
    log(f"{counts['total']} findings to act on, {counts['noise']} likely noise ({raw_count} raw before merging): {sev}; "
        f"KEV {counts['kev']}, malware {counts['malware']}, new {counts['recent']}, ignored {counts['ignored']}")

    failed_tools = [r.name for r in results if r.status == "error"]
    if failed_tools:
        log(f"WARNING: these scanners failed, coverage is incomplete: {', '.join(failed_tools)}")
    if fail_on != "none":
        limit = SEVERITY_RANK[fail_on]
        blocking = [f for f in findings if not f.ignored and not f.noise and SEVERITY_RANK[f.severity] >= limit
                    and (f.production or not a.fail_on_production_only)]
        if blocking:
            log(f"FAIL: {len(blocking)} open finding(s) at or above '{fail_on}'")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
