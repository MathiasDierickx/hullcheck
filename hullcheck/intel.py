"""Fresh threat intelligence, fetched at scan time.

- CISA KEV: vulnerabilities known to be exploited in the wild right now.
- FIRST EPSS: probability that a CVE gets exploited in the next 30 days.
- OSV.dev: publication date of each advisory, to flag recently disclosed issues.

Only advisory ids leave the machine, never code or package lists.
"""
from __future__ import annotations

import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .model import Finding

KEV_URLS = [
    # CISA's own mirror on GitHub; cisa.gov rejects many non-browser clients.
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
OSV_URL = "https://api.osv.dev/v1/vulns/"
UA = {"User-Agent": "hullcheck (open-source security scanner)"}


def _get(url: str, timeout=30):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return json.load(r)


def enrich(findings: list[Finding], recent_days: int, log) -> dict:
    deps = [f for f in findings if f.category in ("dependency", "malware")]
    info = {"kev_catalog": None, "kev_count": 0, "epss_lookups": 0, "osv_lookups": 0}
    if not deps:
        return info

    # CISA KEV
    try:
        kev = None
        for url in KEV_URLS:
            try:
                kev = _get(url)
                break
            except Exception as e:
                last = e
        if kev is None:
            raise last
        info["kev_catalog"] = kev.get("catalogVersion") or kev.get("dateReleased")
        info["kev_count"] = len(kev.get("vulnerabilities", []))
        by_cve = {v["cveID"]: v for v in kev.get("vulnerabilities", [])}
        for f in deps:
            hit = next((by_cve[i] for i in f.ids if i in by_cve), None)
            if hit:
                f.kev = True
                f.kev_added = f.kev_added or hit.get("dateAdded")
    except Exception as e:
        log(f"CISA KEV unavailable: {e}")

    # EPSS for CVEs the scanners did not score
    missing = sorted({i for f in deps if f.epss is None for i in f.ids if i.startswith("CVE-")})
    scores = {}
    for chunk in [missing[i:i + 80] for i in range(0, len(missing), 80)]:
        try:
            for row in _get(EPSS_URL + ",".join(chunk)).get("data", []):
                scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
            info["epss_lookups"] += len(chunk)
        except Exception as e:
            log(f"EPSS unavailable: {e}")
            break
    for f in deps:
        if f.epss is None:
            best = max((scores[i] for i in f.ids if i in scores), default=None)
            if best:
                f.epss, f.epss_percentile = best

    # Publication dates from OSV.dev
    need = sorted({f.rule_id for f in deps if not f.published or f.title.endswith(f.rule_id)})

    def fetch(vid):
        try:
            return vid, _get(OSV_URL + vid, timeout=20)
        except Exception:
            return vid, None
    with ThreadPoolExecutor(max_workers=16) as pool:
        records = dict(pool.map(fetch, need))
    info["osv_lookups"] = len(need)
    for f in deps:
        rec = records.get(f.rule_id)
        if rec:
            f.published = f.published or rec.get("published")
            if f.title.endswith(f.rule_id) and rec.get("summary"):
                f.title = f"{f.package} {f.version}: {rec['summary']}"
            if not f.description:
                f.description = (rec.get("details") or rec.get("summary") or "")[:4000]

    cutoff = datetime.now(timezone.utc) - timedelta(days=recent_days)
    for f in deps:
        if f.published:
            try:
                f.recent = datetime.fromisoformat(f.published.replace("Z", "+00:00")) >= cutoff
            except ValueError:
                pass
    return info
