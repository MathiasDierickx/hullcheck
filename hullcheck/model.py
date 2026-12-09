"""The one finding shape every scanner's output is turned into."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 … critical=4

# Categories, in the order the report shows them.
CATEGORIES = {
    "malware": "Malicious package",
    "dependency": "Vulnerable dependency",
    "secret": "Exposed secret",
    "code": "Code issue (SAST)",
    "iac": "Infrastructure / config",
    "ci": "CI/CD pipeline",
    "license": "License risk",
    "eol": "End-of-life software",
    "domain": "Domain / web exposure",
}


@dataclass
class Location:
    path: str
    line: int | None = None
    end_line: int | None = None
    commit: str | None = None  # set when only found in git history

    def key(self) -> tuple:
        return (self.path, self.line, self.commit)


@dataclass
class Finding:
    category: str                 # one of CATEGORIES
    rule_id: str                  # CVE/GHSA id, semgrep rule, checkov id …
    title: str
    severity: str                 # one of SEVERITIES
    sources: list[str]            # tools that reported it
    locations: list[Location] = field(default_factory=list)
    description: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    # dependency findings
    package: str | None = None
    version: str | None = None
    ecosystem: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    fix: str | None = None        # lowest fixed version above the current one
    # threat intel
    kev: bool = False             # CISA Known Exploited Vulnerabilities
    kev_added: str | None = None
    epss: float | None = None     # probability of exploitation in 30 days
    epss_percentile: float | None = None
    published: str | None = None  # ISO date of first disclosure
    recent: bool = False
    cwe: list[str] = field(default_factory=list)
    # triage
    production: bool = True       # False when every location is test/example/docs
    priority: int = 0
    ignored: str | None = None    # reason, when matched by an ignore rule
    dev_only: bool = False        # package only used by development or test tooling
    noise: str | None = None      # why this is probably not worth acting on (hidden by default)

    @property
    def ids(self) -> set[str]:
        return {self.rule_id, *self.aliases}

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ids"] = sorted(self.ids)
        return d


def norm_severity(value) -> str:
    """Map the many severity vocabularies (and CVSS scores) onto SEVERITIES."""
    if value is None:
        return "medium"
    if isinstance(value, (int, float)) or _is_number(value):
        score = float(value)
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
        return "info"
    v = str(value).strip().lower()
    return {
        "critical": "critical",
        "error": "high",
        "high": "high",
        "moderate": "medium",
        "medium": "medium",
        "warning": "medium",
        "low": "low",
        "negligible": "info",
        "info": "info",
        "informational": "info",
        "note": "info",
        "unknown": "medium",
        "": "medium",
    }.get(v, "medium")


def _is_number(v) -> bool:
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


def version_key(v: str):
    """Rough cross-ecosystem version ordering (1.10 > 1.9, numbers before text)."""
    import re
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+_]", v or "")]


def next_fix(current: str | None, fixed: list[str]) -> str | None:
    """Lowest fixed version above the current one (not a downgrade to an older branch)."""
    above = sorted((v for v in fixed if version_key(v) > version_key(current or "")), key=version_key)
    return above[0] if above else None
