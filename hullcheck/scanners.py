"""Wrappers around the bundled open-source scanners.

Each scanner runs its tool, keeps the raw output in <out>/raw/ and turns it into
Finding objects. No detection logic lives here: that is the tools' job.
"""
from __future__ import annotations

import hashlib
import json
import re
import os
import shutil
import subprocess
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .model import Finding, Location, norm_severity


@dataclass
class Context:
    target: Path            # the original folder (with .git)
    workspace: Path         # tracked files only
    raw: Path               # where raw tool output goes
    is_git: bool
    sast_configs: list[str] = field(default_factory=lambda: [os.environ.get("HULLCHECK_RULES", "rules")])
    history: bool = True
    offline: bool = False
    timeout: int = 1800


@dataclass
class Result:
    name: str
    status: str = "ok"      # ok | skipped | error
    detail: str = ""
    version: str = ""
    seconds: float = 0.0
    findings: list[Finding] = field(default_factory=list)


class Scanner:
    name = ""
    tool = ""               # executable
    purpose = ""

    def applicable(self, ctx: Context) -> str | None:
        """Return a reason to skip, or None to run."""
        return None

    def run(self, ctx: Context) -> list[Finding]:
        raise NotImplementedError

    # helpers -----------------------------------------------------------------
    def exec(self, ctx: Context, args: list[str], ok_codes=(0,), stdout_to: Path | None = None) -> subprocess.CompletedProcess:
        log = ctx.raw / f"{self.name}.log"
        with open(log, "w") as lf:
            out = open(stdout_to, "w") if stdout_to else lf
            try:
                p = subprocess.run(args, stdout=out, stderr=lf, text=True, timeout=ctx.timeout)
            finally:
                if stdout_to:
                    out.close()
        if p.returncode not in ok_codes:
            tail = log.read_text(errors="replace")[-1500:]
            raise RuntimeError(f"{args[0]} exited with {p.returncode}: {tail.strip()}")
        return p

    def rel(self, ctx: Context, path: str) -> str:
        """Paths relative to the repository root, with forward slashes."""
        p = str(path).replace("\\", "/")
        for root in (str(ctx.workspace), str(ctx.target)):
            if p == root or p.startswith(root.rstrip("/") + "/"):
                p = p[len(root):]
                break
        return p.lstrip("/").replace("\\", "/")

    def version(self) -> str:
        try:
            p = subprocess.run([self.tool, "--version"], capture_output=True, text=True, timeout=60)
            line = (p.stdout or p.stderr).strip().splitlines()[0]
            return line.replace("Version:", "").replace(self.tool, "").replace("version", "").strip(" :v")
        except Exception:
            return "?"


def has_files(root: Path, *globs: str) -> bool:
    for g in globs:
        if next(root.glob(g), None) is not None:
            return True
    return False


# --------------------------------------------------------------------------- #
# Dependencies
# --------------------------------------------------------------------------- #

def purl_type(purl: str | None, fallback: str | None = None) -> str:
    if purl and purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0].lower()
    return (fallback or "unknown").lower()


class Grype(Scanner):
    name, tool = "grype", "grype"
    purpose = "Vulnerable dependencies (all ecosystems), with CISA KEV, EPSS and risk score"

    def run(self, ctx):
        out = ctx.raw / "grype.json"
        if ctx.offline:
            os.environ["GRYPE_DB_AUTO_UPDATE"] = "false"
        self.exec(ctx, ["grype", f"dir:{ctx.workspace}", "-o", "json", "--file", str(out), "-q"])
        data = json.loads(out.read_text())
        findings = []
        for m in data.get("matches", []):
            v, a = m["vulnerability"], m["artifact"]
            related = m.get("relatedVulnerabilities") or []
            aliases = sorted({r["id"] for r in related if r.get("id") and r["id"] != v["id"]})
            desc = v.get("description") or next((r.get("description") for r in related if r.get("description")), "")
            epss = sorted(v.get("epss") or [], key=lambda e: -e.get("epss", 0))
            kev = v.get("knownExploited") or []
            cwes = sorted({c.get("cwe") for c in (v.get("cwes") or []) if c.get("cwe")})
            fix = v.get("fix") or {}
            findings.append(Finding(
                category="dependency",
                rule_id=v["id"],
                title=f"{a['name']} {a['version']}: {v['id']}",
                severity=norm_severity(v.get("severity")),
                sources=[self.name],
                # grype paths are relative to the scanned folder, with a leading slash
                locations=[Location(loc.get("path", "").lstrip("/")) for loc in a.get("locations", [])],
                description=desc or "",
                aliases=aliases,
                references=(v.get("urls") or [])[:8],
                package=a["name"], version=a["version"],
                ecosystem=purl_type(a.get("purl"), a.get("type")),
                fixed_versions=(fix.get("versions") or []) if fix.get("state") == "fixed" else [],
                kev=bool(kev),
                kev_added=(kev[0].get("dateAdded") if kev else None),
                epss=epss[0]["epss"] if epss else None,
                epss_percentile=epss[0].get("percentile") if epss else None,
                cwe=cwes,
            ))
        return findings


class OsvScanner(Scanner):
    name, tool = "osv-scanner", "osv-scanner"
    purpose = "Vulnerable and malicious dependencies from OSV.dev (also .csproj without lockfile)"

    def applicable(self, ctx):
        return "offline mode" if ctx.offline else None

    def run(self, ctx):
        out = ctx.raw / "osv-scanner.json"
        # exit 1 = vulnerabilities found, 128 = no packages found
        args = ["osv-scanner", "scan", "source", "-r", "--allow-no-lockfiles",
                "--licenses=" + ",".join(LICENSE_ALLOW), "--all-packages",
                "--format", "json", "--output-file", str(out), str(ctx.workspace)]
        self.notes = []
        try:
            self.exec(ctx, args, ok_codes=(0, 1, 128))
        except RuntimeError:
            # A manifest whose transitive dependencies cannot be resolved (e.g. a
            # requirements.txt with conflicting pins) aborts the whole scan: retry
            # with only the versions written in the manifests and lockfiles.
            self.exec(ctx, args[:3] + ["--no-resolve"] + args[3:], ok_codes=(0, 1, 128))
            self.notes.append("transitive resolution failed, scanned declared versions only")
        if not out.exists() or not out.read_text().strip():
            return []
        data = json.loads(out.read_text())
        findings = []
        for res in data.get("results") or []:
            path = self.rel(ctx, res.get("source", {}).get("path", ""))
            for p in res.get("packages") or []:
                pkg = p["package"]
                lic = _license_finding(p, path)
                if lic:
                    findings.append(lic)
                vulns = {v["id"]: v for v in p.get("vulnerabilities") or []}
                for grp in p.get("groups") or []:
                    ids = grp.get("ids") or []
                    if not ids:
                        continue
                    primary = vulns.get(ids[0], {})
                    all_ids = set(ids) | set(grp.get("aliases") or [])
                    malicious = any(i.startswith("MAL-") for i in all_ids)
                    sev = grp.get("max_severity") or (primary.get("database_specific") or {}).get("severity")
                    rule_id = next((i for i in ids if i.startswith(("GHSA-", "MAL-"))), ids[0])
                    findings.append(Finding(
                        category="malware" if malicious else "dependency",
                        rule_id=rule_id,
                        title=f"{pkg['name']} {pkg.get('version', '')}: "
                              + (primary.get("summary") or rule_id),
                        severity="critical" if malicious else norm_severity(sev),
                        sources=[self.name],
                        locations=[Location(path)],
                        description=(primary.get("details") or primary.get("summary") or "")[:4000],
                        aliases=sorted(all_ids - {rule_id}),
                        references=[r["url"] for r in (primary.get("references") or [])][:8],
                        package=pkg["name"], version=pkg.get("version"),
                        ecosystem=purl_type(pkg.get("purl"), pkg.get("ecosystem")),
                        fixed_versions=_osv_fixed(primary, pkg["name"]),
                        published=primary.get("published"),
                        cwe=(primary.get("database_specific") or {}).get("cwe_ids") or [],
                    ))
        return findings


# Licenses that need no review when a dependency is used in an application.
# Weak copyleft (LGPL, MPL, EPL) is fine for dependencies that are not modified.
LICENSE_ALLOW = [
    "MIT", "MIT-0", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "BSD-1-Clause",
    "CC0-1.0", "Unlicense", "BlueOak-1.0.0", "Python-2.0", "PSF-2.0", "Zlib", "WTFPL",
    "CC-BY-3.0", "CC-BY-4.0", "BSL-1.0", "OFL-1.1", "Artistic-2.0", "X11", "UPL-1.0", "Unicode-DFS-2016",
    "Unicode-3.0", "MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
    "LGPL-3.0-or-later", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "W3C", "Ruby",
]
STRONG_COPYLEFT = ("GPL", "AGPL", "SSPL", "EUPL", "OSL", "CPAL", "RPL", "Sleepycat")


def _license_finding(p: dict, path: str) -> Finding | None:
    """A dependency whose license is not in LICENSE_ALLOW (data from deps.dev).
    Unknown licenses are skipped: deps.dev lacks data for many scoped npm packages."""
    bad = [v for v in p.get("license_violations") or [] if v.upper() not in ("UNKNOWN", "")]
    if not bad:
        return None
    pkg = p["package"]
    bad = [v for v in bad if "classpath-exception" not in v.lower()]  # GPL with Classpath exception: fine to link
    if not bad:
        return None
    text = " AND ".join(bad)
    eco = (pkg.get("ecosystem") or "").lower()
    if text == "non-standard" and eco in ("maven", "nuget", "pypi", "rubygems", "go"):
        sev, why = "low", ("license not recognised: deps.dev could not map the license name in the package "
                           "metadata to a standard one, which is common for Java, .NET and Python packages")
    elif any(x in text for x in ("non-standard", "LicenseRef", "Commercial", "BUSL", "Elastic", "Commons-Clause")):
        sev, why = "high", "non-standard or commercial license: check whether your use needs a paid license"
    elif any(x in text and "LGPL" not in text for x in STRONG_COPYLEFT):
        sev, why = "high", "strong copyleft: distributing or offering this as a service may oblige you to publish your source"
    elif "NC" in text or "Hippocratic" in text or "JSON" in text:
        sev, why = "medium", "license restricts fields of use (not open source by the OSI definition)"
    else:
        sev, why = "low", "license outside the default allow list: check that it fits"
    return Finding(
        category="license", rule_id=f"license:{text}",
        title=f"{text} license in {pkg['name']} {pkg.get('version', '')}",
        severity=sev, sources=["osv-scanner"], locations=[Location(path)],
        description=f"{why}. License data from deps.dev.",
        package=pkg["name"], version=pkg.get("version"),
        ecosystem=purl_type(pkg.get("purl"), pkg.get("ecosystem")),
    )


def _osv_fixed(vuln: dict, name: str) -> list[str]:
    fixed = []
    for aff in vuln.get("affected") or []:
        if (aff.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges") or []:
            fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return sorted(set(fixed))


# --------------------------------------------------------------------------- #
# Trivy: secrets, misconfiguration, licenses (+ SBOM)
# --------------------------------------------------------------------------- #

def _looks_like_placeholder(path: Path, line: int | None) -> bool:
    """True when the quoted values on the line are dummies such as 'AKIA0000000000000000'
    or 'xxxxxxxx': long, but made of at most four distinct characters after a known prefix."""
    try:
        text = path.read_text(errors="replace").splitlines()[(line or 0) - 1]
    except (OSError, IndexError):
        return False
    values = re.findall(r"[=:]\s*['\"]?([A-Za-z0-9/+=_.\-]{16,})", text)
    return bool(values) and all(len(set(v[4:])) <= 4 for v in values)


class Trivy(Scanner):
    name, tool = "trivy", "trivy"
    purpose = "Secrets, IaC misconfiguration (Docker, k8s, Terraform, ARM, Helm), licenses, SBOM"
    MISCONFIG = ["azure-arm", "cloudformation", "dockerfile", "helm", "kubernetes", "terraform",
                 "terraformplan-json", "terraformplan-snapshot", "ansible"]

    def run(self, ctx):
        out = ctx.raw / "trivy.json"
        args = ["trivy", "fs", "--quiet", "--scanners", "secret,misconfig,license",
                "--format", "json", "--output", str(out), str(ctx.workspace)]
        if ctx.offline:
            args.insert(2, "--skip-db-update")
        self.notes = []
        try:
            self.exec(ctx, args)
        except RuntimeError:
            # Trivy's CloudFormation parser can panic on unusual templates (seen in
            # 0.77 on IAM policies). Checkov also checks CloudFormation, so retry
            # without it rather than lose secrets, licenses and the other IaC checks.
            self.exec(ctx, args[:-1] + ["--misconfig-scanners", ",".join(
                s for s in self.MISCONFIG if s != "cloudformation"), args[-1]])
            self.notes.append("CloudFormation skipped after a Trivy crash (Checkov still covers it)")
        # Software bill of materials, handy for clients and audits.
        self.exec(ctx, ["trivy", "fs", "--quiet", "--format", "cyclonedx",
                        "--output", str(ctx.raw.parent / "sbom.cdx.json"), str(ctx.workspace)])
        data = json.loads(out.read_text())
        findings = []
        for r in data.get("Results") or []:
            target = self.rel(ctx, r.get("Target", ""))
            for s in r.get("Secrets") or []:
                placeholder = _looks_like_placeholder(ctx.workspace / target, s.get("StartLine"))
                findings.append(Finding(
                    category="secret", rule_id=s.get("RuleID", "secret"),
                    title=s.get("Title") or s.get("RuleID", "Secret"),
                    severity=norm_severity(s.get("Severity")), sources=[self.name],
                    locations=[Location(target, s.get("StartLine"), s.get("EndLine"))],
                    description=f"{s.get('Category', '')} secret in the current code: {s.get('Match', '')}"[:500],
                ))
                if placeholder:
                    findings[-1].severity = "info"
                    findings[-1].title += " (looks like a placeholder value)"
            for m in r.get("Misconfigurations") or []:
                if m.get("Status") == "PASS":
                    continue
                cm = m.get("CauseMetadata") or {}
                findings.append(Finding(
                    category="iac", rule_id=m.get("AVDID") or m.get("ID"),
                    title=m.get("Title") or m.get("ID"),
                    severity=norm_severity(m.get("Severity")), sources=[self.name],
                    locations=[Location(target, cm.get("StartLine"), cm.get("EndLine"))],
                    description=" ".join(x for x in (m.get("Message"), m.get("Resolution")) if x),
                    references=[u for u in [m.get("PrimaryURL")] if u],
                ))
            for lic in r.get("Licenses") or []:
                if lic.get("Category") not in ("forbidden", "restricted"):
                    continue
                pkg = lic.get("PkgName") or ""
                findings.append(Finding(
                    category="license", rule_id=f"license:{lic.get('Name')}",
                    title=f"{lic.get('Name')} ({lic.get('Category')}){' in ' + pkg if pkg else ''}",
                    severity="high" if lic.get("Category") == "forbidden" else "medium",
                    sources=[self.name],
                    locations=[Location(self.rel(ctx, lic.get("FilePath") or target))],
                    description=f"License category '{lic.get('Category')}': check whether it fits how the software is distributed.",
                    package=pkg or None,
                ))
        return findings


# --------------------------------------------------------------------------- #
# Code (SAST)
# --------------------------------------------------------------------------- #

class Opengrep(Scanner):
    name, tool = "opengrep", "opengrep"
    purpose = "Static analysis of your own code (GitLab SAST rules: C, C#, Go, Java, JS/TS, Kotlin, Python, Scala, Swift)"

    def run(self, ctx):
        out = ctx.raw / "opengrep.json"
        args = ["opengrep", "scan", "--json", "--quiet", "--timeout", "30",
                "--max-target-bytes", "2000000", "-o", str(out)]
        for c in ctx.sast_configs:
            args += ["--config", c]
        # exit 2 = some rule or file could not be parsed; the other rules still ran
        self.exec(ctx, [*args, str(ctx.workspace)], ok_codes=(0, 1, 2))
        if not out.exists():
            raise RuntimeError("opengrep produced no output")
        data = json.loads(out.read_text())
        self.warnings = sorted({e.get("rule_id", "").rsplit(".", 1)[-1] for e in data.get("errors") or []
                                if e.get("type") == "Rule parse error"})
        findings = []
        for r in data.get("results") or []:
            e = r.get("extra") or {}
            md = e.get("metadata") or {}
            if md.get("category") and md["category"] != "security":
                continue
            sev = md.get("security-severity") or e.get("severity")
            if md.get("impact") and md.get("likelihood"):
                sev = _risk_matrix(md["impact"], md["likelihood"], md.get("confidence"))
            cwe = md.get("cwe") or []
            rule = r["check_id"].rsplit(".", 1)[-1]
            findings.append(Finding(
                category="code", rule_id=rule,
                title=md.get("shortDescription") or _short_rule(rule),
                severity=norm_severity(sev), sources=[self.name],
                locations=[Location(self.rel(ctx, r["path"]), r["start"]["line"], r["end"]["line"])],
                description=e.get("message", "").strip(),
                references=([md["source"]] if md.get("source") else []) + list(md.get("references") or [])[:4],
                cwe=[c.split(":")[0] for c in (cwe if isinstance(cwe, list) else [cwe])],
            ))
        return findings


def _short_rule(rule: str) -> str:
    return rule.split("_rule-")[-1].replace("-", " ").replace("_", " ").capitalize()


def _risk_matrix(impact: str, likelihood: str, confidence: str | None) -> str:
    score = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    s = score.get(impact.upper(), 2) + score.get(likelihood.upper(), 2)
    if (confidence or "").upper() == "LOW":
        s -= 1
    return "high" if s >= 6 else "medium" if s >= 4 else "low"


# --------------------------------------------------------------------------- #
# Secrets in git history
# --------------------------------------------------------------------------- #

NOISY_SECRET_RULES = ("generic-api-key", "generic-secret")  # the noisy ones get a lower default


class Gitleaks(Scanner):
    name, tool = "gitleaks", "gitleaks"
    purpose = "Secrets anywhere in the git history (rotate them even if deleted since)"

    def applicable(self, ctx):
        if not ctx.is_git:
            return "not a git repository"
        if not ctx.history:
            return "history scan disabled"
        return None

    def run(self, ctx):
        out = ctx.raw / "gitleaks.json"
        args = ["gitleaks", "git", "--redact", "--no-banner", "--report-format", "json",
                "--report-path", str(out), "--exit-code", "0", str(ctx.target)]
        self.exec(ctx, args)
        leaks = json.loads(out.read_text() or "[]")
        # The same secret shows up once per commit that touched the file. Report one
        # finding per rule and folder, with how many files and commits are involved.
        groups: dict[tuple, list] = defaultdict(list)
        for lk in leaks:
            folder = str(PurePosixPath(lk["File"]).parent)
            groups[(lk["RuleID"], folder)].append(lk)
        findings = []
        for (rule, folder), items in groups.items():
            files = sorted({i["File"] for i in items})
            commits = {i["Commit"] for i in items}
            in_tree = [f for f in files if (ctx.target / f).is_file()]
            newest = max(items, key=lambda i: i.get("Date", ""))
            noisy = rule in NOISY_SECRET_RULES
            sev = "medium" if noisy else "high"
            if len(files) > 3 and noisy:
                sev = "low"   # many similar hits in one folder: almost always ids/hashes
            locs = [Location(f, i["StartLine"], i["EndLine"], None if f in in_tree else i["Commit"][:12])
                    for f in files[:20] for i in [next(x for x in items if x["File"] == f)]]
            where = folder if len(files) > 1 else files[0]
            findings.append(Finding(
                category="secret", rule_id=rule,
                title=f"{items[0].get('Description', rule).split(',')[0]} in {where}",
                severity=sev, sources=[self.name], locations=locs,
                description=(f"{len(items)} hit(s) in {len(files)} file(s) across {len(commits)} commit(s); "
                             f"latest {newest.get('Date', '')[:10]} in {newest['Commit'][:12]}. "
                             + ("Still in the current code." if in_tree else "Only in git history: rotate the secret, removing the file is not enough.")),
            ))
        return findings


# --------------------------------------------------------------------------- #
# IaC and CI
# --------------------------------------------------------------------------- #

class Checkov(Scanner):
    name, tool = "checkov", "checkov"
    purpose = "IaC policies: Terraform, Bicep, ARM, CloudFormation, k8s, Helm, Dockerfile, CI configs"

    def run(self, ctx):
        out = ctx.raw / "checkov.json"
        self.exec(ctx, ["checkov", "-d", str(ctx.workspace), "-o", "json", "--quiet", "--compact",
                        "--skip-download", "--skip-framework", "secrets", "sca_package", "sca_image"],
                  ok_codes=(0, 1), stdout_to=out)
        text = out.read_text().strip()
        if not text:
            return []
        data = json.loads(text)
        reports = data if isinstance(data, list) else [data]
        findings = []
        for rep in reports:
            if not isinstance(rep, dict):
                continue
            for c in (rep.get("results") or {}).get("failed_checks") or []:
                lines = c.get("file_line_range") or [None, None]
                findings.append(Finding(
                    category="ci" if "pipeline" in rep.get("check_type", "") or "github" in rep.get("check_type", "") else "iac",
                    rule_id=c["check_id"], title=c.get("check_name") or c["check_id"],
                    severity=norm_severity(c.get("severity") or "medium"), sources=[self.name],
                    locations=[Location(self.rel(ctx, c.get("repo_file_path") or c.get("file_path", "")).lstrip("/"),
                                        lines[0] or None, lines[1] or None)],
                    description=f"Resource: {c.get('resource', '')}",
                    references=[u for u in [c.get("guideline")] if u],
                ))
        return findings


class Zizmor(Scanner):
    name, tool = "zizmor", "zizmor"
    purpose = "GitHub Actions workflow security (injection, excessive permissions, unpinned actions)"

    def applicable(self, ctx):
        if not has_files(ctx.workspace, ".github/workflows/*.yml", ".github/workflows/*.yaml", "**/action.yml"):
            return "no GitHub Actions workflows"
        return None

    def run(self, ctx):
        out = ctx.raw / "zizmor.json"
        args = ["zizmor", "--format", "json", str(ctx.workspace)]
        if ctx.offline or not os.environ.get("GH_TOKEN"):
            args.insert(1, "--offline")
        # zizmor exits 10-14 when it finds something
        self.exec(ctx, args, ok_codes=(0, 10, 11, 12, 13, 14), stdout_to=out)
        data = json.loads(out.read_text() or "[]")
        findings = []
        for f in data:
            det = f.get("determinations") or {}
            locs = []
            for loc in f.get("locations") or []:
                sym = (loc.get("symbolic") or {}).get("key") or {}
                local = sym.get("Local") or {}
                path = local.get("verbatim_path") or local.get("given_path") or local.get("prefix") or ""
                row = (((loc.get("concrete") or {}).get("location") or {}).get("start_point") or {}).get("row")
                if path:
                    locs.append(Location(self.rel(ctx, path), row + 1 if row is not None else None))
            ann = next((((l.get("symbolic") or {}).get("annotation")) for l in f.get("locations") or []
                        if (l.get("symbolic") or {}).get("kind") == "Primary"), "")
            findings.append(Finding(
                category="ci", rule_id=f"zizmor/{f.get('ident')}",
                title=(f.get("desc") or f.get("ident")) + (f": {ann}" if ann else ""),
                severity=norm_severity(det.get("severity")), sources=[self.name], locations=locs[:1],
                description=f"Confidence: {det.get('confidence', '?')}",
                references=[u for u in [f.get("url")] if u],
            ))
        return findings


ALL = [Grype, OsvScanner, Trivy, Opengrep, Gitleaks, Checkov, Zizmor]


def run_one(cls, ctx: Context) -> Result:
    s = cls()
    res = Result(s.name)
    if shutil.which(s.tool) is None:
        res.status, res.detail = "skipped", f"{s.tool} not installed (use the Docker image)"
        return res
    reason = s.applicable(ctx)
    if reason:
        res.status, res.detail = "skipped", reason
        return res
    res.version = s.version()
    t0 = time.time()
    try:
        res.findings = s.run(ctx)
        res.detail = f"{len(res.findings)} finding(s)"
        if getattr(s, "warnings", None):
            res.detail += f"; skipped unparsable rule(s): {', '.join(s.warnings)}"
        if getattr(s, "notes", None):
            res.detail += "; " + "; ".join(s.notes)
    except Exception as e:  # one broken tool must not sink the whole scan
        res.status, res.detail = "error", str(e)[:1500]
    res.seconds = round(time.time() - t0, 1)
    return res


def fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:16]
