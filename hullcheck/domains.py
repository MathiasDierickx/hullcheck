"""Domain scan (--domain): what an outsider sees of a domain.

1. subfinder  passive subdomain discovery (certificate logs, DNS datasets)    MIT
2. checkdmarc SPF, DMARC, MX/STARTTLS and DNSSEC of each given domain          Apache-2.0
3. httpx      which hosts answer over HTTP(S), with titles, tech and headers   MIT
4. headers    HSTS, CSP, clickjacking and MIME-sniffing protection (own check)
5. nuclei     misconfigurations, exposed files and panels, subdomain takeover
              and known web CVEs; templates are updated on every run           MIT
6. testssl.sh protocols, ciphers, certificate and TLS vulnerabilities          GPL-2.0

Everything sends ordinary requests, like a browser or a search engine would;
nuclei templates tagged intrusive, dos, fuzz, bruteforce or osint are left out.
Only scan domains you own or have written permission to test.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

from .model import Finding, Location, norm_severity
from .scanners import Result

PURPOSES = {
    "subfinder": "Subdomains from passive sources (certificate transparency, DNS datasets)",
    "checkdmarc": "E-mail and DNS security: SPF, DMARC, MX STARTTLS, DNSSEC",
    "httpx": "Which hosts answer over HTTP(S), their technology and security headers",
    "nuclei": "Web misconfigurations, exposures, subdomain takeover, known web CVEs (templates updated each run)",
    "testssl.sh": "TLS protocols, ciphers, certificates and TLS vulnerabilities",
}
NUCLEI_EXCLUDE_TAGS = "intrusive,dos,fuzz,bruteforce,osint,headless"
TEMPLATES = Path(os.environ.get("XDG_CACHE_HOME", "/cache")) / "nuclei-templates"


def _run(args, log_file: Path, timeout: int, stdin: str | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    with open(log_file, "a") as lf:
        return subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=lf, text=True, timeout=timeout,
                              env={**os.environ, **(env or {})})


def _version(tool: str, flag="-version") -> str:
    try:
        p = subprocess.run([tool, flag], capture_output=True, text=True, timeout=30)
        import re
        m = re.search(r"v?(\d+\.\d+\.\d+)", p.stdout + p.stderr)
        return m.group(1) if m else "?"
    except Exception:
        return "?"


def _step(name: str, fn, *args) -> Result:
    res = Result(name)
    if shutil.which(name) is None:
        res.status, res.detail = "skipped", f"{name} not installed (use the Docker image)"
        return res
    res.version = _version(name, "--version" if name in ("testssl.sh", "checkdmarc") else "-version")
    t0 = time.time()
    try:
        res.findings, res.detail = fn(*args)
        res.status = "ok"
    except Exception as e:  # one broken tool must not sink the scan
        res.status, res.detail = "error", str(e)[:500]
    res.seconds = round(time.time() - t0, 1)
    return res


# --------------------------------------------------------------------------- #
def scan(domains: list[str], raw: Path, a, log) -> tuple[list[Result], dict]:
    raw = raw / "domains"
    raw.mkdir(parents=True, exist_ok=True)
    results: list[Result] = []
    hosts = set(domains)

    if not a.no_subdomains:
        def subs():
            out = _run(["subfinder", "-silent", "-all", "-max-time", "3", "-timeout", "20"]
                       + sum((["-d", d] for d in domains), []), raw / "subfinder.log", 300)
            found = {h.strip().lower() for h in out.stdout.splitlines() if h.strip()}
            (raw / "subdomains.txt").write_text("\n".join(sorted(found)))
            hosts.update(found)
            return [], f"{len(found)} subdomain(s)"
        results.append(_step("subfinder", subs))

    results.append(_step("checkdmarc", _checkdmarc, domains, raw))

    live: list[dict] = []

    def probe():
        out = _run(["httpx", "-silent", "-json", "-irh", "-title", "-td", "-sc", "-fr", "-nc",
                    "-timeout", "10", "-retries", "1", "-p", "http:80,https:443"],
                   raw / "httpx.log", 600, stdin="\n".join(sorted(hosts)))
        (raw / "httpx.jsonl").write_text(out.stdout)
        for line in out.stdout.splitlines():
            try:
                live.append(json.loads(line))
            except ValueError:
                continue
        return _header_findings(live), f"{len(live)} live URL(s) on {len({_host(x) for x in live})} host(s)"
    results.append(_step("httpx", probe))

    # Most interesting hosts first: the given domains, then the rest alphabetically.
    web_hosts = sorted({_host(x) for x in live}, key=lambda h: (h not in domains, h))[: a.max_hosts]
    urls = sorted({x.get("url") for x in live if _host(x) in web_hosts and x.get("url")})
    if len({_host(x) for x in live}) > a.max_hosts:
        log(f"domains: testing {a.max_hosts} of {len({_host(x) for x in live})} web hosts (raise with --max-hosts)")
    if urls:
        results.append(_step("nuclei", _nuclei, urls, raw))
        https_hosts = sorted({_host(x) for x in live if x.get("url", "").startswith("https://")
                              and _host(x) in web_hosts})
        if https_hosts and not a.no_tls:
            results.append(_step("testssl.sh", _testssl, https_hosts[:10], raw))
    info = {"domains": domains, "hosts": len(hosts), "live_urls": len(live), "tested_hosts": web_hosts}
    for r in results:
        r.purpose = PURPOSES.get(r.name, "")
    return results, info


def _host(x: dict) -> str:
    return (x.get("host") or urlparse(x.get("url", "")).hostname or "").lower()


# --------------------------------------------------------------------------- #
def _checkdmarc(domains: list[str], raw: Path):
    # Public resolvers with a longer timeout: Docker's built-in DNS forwarder times out on
    # the many lookups checkdmarc makes, which shows up as bogus record errors.
    out = _run(["checkdmarc", "-f", "json", "-n", "1.1.1.1", "8.8.8.8", "-t", "6", *domains],
               raw / "checkdmarc.log", 300)
    (raw / "checkdmarc.json").write_text(out.stdout)
    data = json.loads(out.stdout or "[]")
    data = data if isinstance(data, list) else [data]
    findings = []

    def add(domain, rid, title, sev, desc):
        findings.append(Finding(category="domain", rule_id=f"dns/{rid}", title=f"{title} ({domain})",
                                severity=sev, sources=["checkdmarc"], locations=[Location(f"dns:{domain}")],
                                description=desc))

    for d in data:
        dom = d.get("domain", "?")
        mx_hosts = (d.get("mx") or {}).get("hosts") or []
        spf, dmarc = d.get("spf") or {}, d.get("dmarc") or {}
        if not spf.get("valid"):
            add(dom, "spf-missing", "No valid SPF record", "medium" if mx_hosts else "low",
                f"{spf.get('error') or 'No SPF record'}. Without SPF anyone can send mail that claims to come "
                "from this domain. Publish 'v=spf1 … -all' (or 'v=spf1 -all' if the domain sends no mail).")
        elif (spf.get("parsed") or {}).get("all") in ("pass", "neutral"):
            add(dom, "spf-weak", "SPF ends in +all or ?all", "medium",
                "The SPF record does not reject other senders; end it with -all or ~all.")
        if not dmarc.get("valid"):
            add(dom, "dmarc-missing", "No valid DMARC record", "high" if mx_hosts else "medium",
                f"{dmarc.get('error') or 'No DMARC record'}. Without DMARC, receivers do not reject spoofed mail "
                "from this domain. Publish _dmarc with p=quarantine or p=reject.")
        else:
            tags = (dmarc.get("tags") or {})
            policy = ((tags.get("p") or {}).get("value") or "").lower()
            if policy == "none":
                add(dom, "dmarc-none", "DMARC policy is p=none", "medium",
                    "p=none only monitors: spoofed mail is still delivered. Move to p=quarantine, then p=reject.")
        for w in (spf.get("warnings") or []) + (dmarc.get("warnings") or []):
            if "timed out" in w or "resolution lifetime" in w:
                continue  # our resolver, not their records
            add(dom, "dns-warning", f"DNS mail record warning: {w[:80]}", "low", w)
        mx = d.get("mx") or {}
        for h in mx.get("hosts") or []:
            if h.get("starttls") is False:
                add(dom, "mx-no-starttls", f"Mail server {h.get('hostname')} does not offer STARTTLS", "medium",
                    "Mail to this domain can travel unencrypted.")
        if d.get("dnssec") is False:
            add(dom, "dnssec-off", "DNSSEC is not enabled", "low",
                "Without DNSSEC, DNS answers for this domain can be spoofed on the way to resolvers.")
    return findings, f"{len(data)} domain(s)"


SECURITY_HEADERS = [
    ("strict-transport-security", "headers/hsts", "No HSTS header", "medium",
     "Browsers may still try plain HTTP first, which allows downgrade attacks. "
     "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("content-security-policy", "headers/csp", "No Content-Security-Policy", "low",
     "A CSP limits the damage of cross-site scripting. Start with a report-only policy."),
    ("x-content-type-options", "headers/nosniff", "No X-Content-Type-Options: nosniff", "low",
     "Browsers may guess content types, which can turn uploads into scripts."),
]


def _header_findings(live: list[dict]) -> list[Finding]:
    groups: dict[str, Finding] = {}

    def add(rid, title, sev, desc, url):
        f = groups.get(rid)
        if f:
            if all(l.path != url for l in f.locations):
                f.locations.append(Location(url))
            return
        groups[rid] = Finding(category="domain", rule_id=rid, title=title, severity=sev, sources=["httpx"],
                              locations=[Location(url)], description=desc)

    for x in live:
        url = x.get("url", "")
        if not url.startswith("https://") or not str(x.get("status_code", "")).startswith("2"):
            if url.startswith("http://") and str(x.get("status_code", "")).startswith("2") \
                    and not x.get("final_url", "").startswith("https://"):
                add("headers/plain-http", "Served over plain HTTP without redirect to HTTPS", "medium",
                    "Visitors who type the address get an unencrypted page. Redirect all HTTP to HTTPS.", url)
            continue
        h = {k.lower().replace("_", "-"): v for k, v in (x.get("header") or {}).items()}
        for name, rid, title, sev, desc in SECURITY_HEADERS:
            if name not in h:
                add(rid, title, sev, desc, url)
        csp = str(h.get("content-security-policy", ""))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            add("headers/clickjacking", "No clickjacking protection (X-Frame-Options or frame-ancestors)", "low",
                "Other sites can frame these pages and trick users into clicking.", url)
    return list(groups.values())


def _nuclei(urls: list[str], raw: Path):
    log = raw / "nuclei.log"
    TEMPLATES.mkdir(parents=True, exist_ok=True)
    # nuclei keeps its template version in $HOME/.config: keep that in the cache volume
    # too, or every run downloads all templates again.
    env = {"HOME": str(TEMPLATES.parent / "nuclei-home")}
    _run(["nuclei", "-ut", "-ud", str(TEMPLATES), "-duc"], log, 300, env=env)
    if not any(TEMPLATES.glob("*/")):
        raise RuntimeError("could not download nuclei-templates (see raw/domains/nuclei.log)")
    out = raw / "nuclei.jsonl"
    _run(["nuclei", "-t", str(TEMPLATES), "-jsonl", "-o", str(out), "-silent", "-duc", "-nc",
          "-severity", "low,medium,high,critical", "-etags", NUCLEI_EXCLUDE_TAGS,
          "-exclude-id", "http-missing-security-headers",
          "-rl", "150", "-c", "25", "-bs", "25", "-timeout", "7", "-retries", "1", "-mhe", "10"],
         log, 1800, stdin="\n".join(urls), env=env)
    groups: dict[str, Finding] = {}
    for line in (out.read_text() if out.exists() else "").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info") or {}
        tid = r.get("template-id", "?")
        where = r.get("matched-at") or r.get("host") or "?"
        if tid in groups:
            if all(l.path != where for l in groups[tid].locations):
                groups[tid].locations.append(Location(where))
            continue
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        cves = [cves] if isinstance(cves, str) else cves
        extra = r.get("extracted-results") or []
        groups[tid] = Finding(
            category="domain", rule_id=f"nuclei/{tid}", title=info.get("name") or tid,
            severity=norm_severity(info.get("severity")), sources=["nuclei"], locations=[Location(where)],
            description="\n\n".join(x for x in [info.get("description"), info.get("remediation"),
                                                 ("Found: " + ", ".join(map(str, extra[:5]))) if extra else ""] if x)[:3000],
            aliases=[c.upper() for c in cves],
            references=[u for u in (info.get("reference") or []) if isinstance(u, str)][:6],
            cwe=[c.upper() for c in (cls.get("cwe-id") or []) if isinstance(c, str)],
        )
    return list(groups.values()), f"{len(groups)} issue(s) on {len(urls)} URL(s)"


# Summaries and repeats of other testssl.sh items; headers are checked from httpx.
TESTSSL_SKIP = {"overall_grade", "security_headers", "cert_notAfter", "intermediate_cert_notAfter",
                "HSTS", "banner_server", "banner_application", "cookie_secure", "cookie_httponly"}


def _testssl(hosts: list[str], raw: Path):
    def one(host):
        jf = raw / f"testssl-{host}.json"
        jf.unlink(missing_ok=True)
        _run(["testssl.sh", "--quiet", "--color", "0", "--warnings", "off", "--ip", "one",
              "--severity", "LOW", "--openssl-timeout", "5", "--connect-timeout", "5",
              "--jsonfile", str(jf), f"{host}:443"], raw / "testssl.log", 900)
        try:
            return host, json.loads(jf.read_text())
        except (OSError, ValueError):
            return host, []

    groups: dict[str, Finding] = {}
    with ThreadPoolExecutor(3) as ex:
        for host, items in ex.map(one, hosts):
            for it in items:
                sev = (it.get("severity") or "").upper()
                rid = it.get("id", "?")
                if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL") or rid.split(" ")[0] in TESTSSL_SKIP:
                    continue
                if rid in groups:
                    if all(l.path != host for l in groups[rid].locations):
                        groups[rid].locations.append(Location(host))
                    continue
                cve = [c for c in (it.get("cve") or "").split() if c.startswith("CVE-")]
                groups[rid] = Finding(
                    category="domain", rule_id=f"tls/{rid}", title=f"TLS: {rid} — {it.get('finding', '')}"[:160],
                    severity=norm_severity(sev), sources=["testssl.sh"], locations=[Location(host)],
                    description=it.get("finding", ""), aliases=cve,
                    cwe=[c for c in (it.get("cwe") or "").split() if c.startswith("CWE")],
                )
    return list(groups.values()), f"{len(groups)} issue(s) on {len(hosts)} host(s)"
