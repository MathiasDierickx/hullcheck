"""End-of-life runtimes, frameworks and base images (data: endoflife.date, MIT).

Software past its end of life gets no security fixes, so every future vulnerability
stays open. Versions come from the dependency inventory (OSV-Scanner) and from
runtime pins in the repository: go.mod, *.csproj, global.json, .nvmrc,
.python-version, .ruby-version, Dockerfile FROM lines and serverless.yml runtimes.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

from .model import Finding, Location
from .repoadvisories import _cache_dir, _load, packages_from_osv

API = "https://endoflife.date/api/v1/products/{product}"
UA = {"User-Agent": "hullcheck (open-source security scanner)"}
TTL = 86400

# Dependency (OSV ecosystem, lower-case name) -> endoflife.date product
PACKAGES = {
    ("Maven", "org.springframework.boot:spring-boot"): "spring-boot",
    ("Maven", "org.springframework:spring-core"): "spring-framework",
    ("Maven", "org.hibernate.orm:hibernate-core"): "hibernate",
    ("Maven", "org.hibernate:hibernate-core"): "hibernate",
    ("Maven", "org.apache.tomcat.embed:tomcat-embed-core"): "tomcat",
    ("Maven", "org.jetbrains.kotlin:kotlin-stdlib"): "kotlin",
    ("Maven", "org.apache.logging.log4j:log4j-core"): "log4j",
    ("npm", "@angular/core"): "angular",
    ("npm", "react"): "react",
    ("npm", "vue"): "vue",
    ("npm", "next"): "nextjs",
    ("npm", "nuxt"): "nuxt",
    ("npm", "electron"): "electron",
    ("npm", "jquery"): "jquery",
    ("npm", "bootstrap"): "bootstrap",
    ("npm", "@nestjs/core"): "nestjs",
    ("npm", "typescript"): "typescript",
    ("PyPI", "django"): "django",
    ("PyPI", "flask"): "flask",
    ("PyPI", "numpy"): "numpy",
    ("PyPI", "pandas"): "pandas",
    ("RubyGems", "rails"): "rails",
    ("Packagist", "laravel/framework"): "laravel",
    ("Packagist", "symfony/symfony"): "symfony",
}

# Dockerfile base image (last path part) -> product
IMAGES = {
    "node": "nodejs", "python": "python", "golang": "go", "ruby": "ruby", "php": "php",
    "openjdk": "openjdk-builds-from-oracle", "eclipse-temurin": "eclipse-temurin",
    "amazoncorretto": "amazon-corretto", "nginx": "nginx", "postgres": "postgresql",
    "mysql": "mysql", "mariadb": "mariadb", "redis": "redis", "mongo": "mongodb",
    "alpine": "alpine-linux", "ubuntu": "ubuntu", "debian": "debian", "aspnet": "dotnet",
    "runtime": "dotnet", "sdk": "dotnet", "elasticsearch": "elasticsearch", "rabbitmq": "rabbitmq",
    "tomcat": "tomcat", "haproxy": "haproxy", "httpd": "apache-http-server",
}
LAMBDA = re.compile(r"\bruntime:\s*['\"]?((?:nodejs|python|ruby|java|dotnet)[\w.]+)", re.I)


def _product(product: str, cache: dict) -> list[dict] | None:
    hit = cache.get(product)
    if hit and time.time() - hit["t"] < TTL:
        return hit["releases"]
    try:
        with urllib.request.urlopen(urllib.request.Request(API.format(product=product), headers=UA), timeout=20) as r:
            releases = [{"name": x["name"], "eol": x.get("isEol"), "eolFrom": x.get("eolFrom"),
                         "latest": (x.get("latest") or {}).get("name")}
                        for x in json.load(r)["result"]["releases"]]
    except urllib.error.HTTPError as e:
        releases = [] if e.code == 404 else None
    except Exception:
        releases = None
    if releases is not None:
        cache[product] = {"t": time.time(), "releases": releases}
    return releases


def _release(version: str, releases: list[dict]) -> dict | None:
    """The release cycle a version belongs to: '3.4.2' -> '3.4', '18.20' -> '18'."""
    version = version.lstrip("vV")
    best = None
    for r in releases:
        n = str(r["name"])
        if version == n or version.startswith(n + "."):
            if best is None or len(n) > len(str(best["name"])):
                best = r
    return best


def _runtime_pins(ws: Path) -> list[tuple[str, str, str, int | None]]:
    """(product, version, file, line) found in the workspace."""
    pins = []

    def add(product, version, path, line=None):
        pins.append((product, version, path.relative_to(ws).as_posix(), line))

    for p in ws.rglob("*"):
        if not p.is_file() or "node_modules" in p.parts or p.stat().st_size > 2_000_000:
            continue
        name = p.name.lower()
        try:
            if name == "go.mod":
                for i, l in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    if m := re.match(r"go (\d+\.\d+)", l):
                        add("go", m.group(1), p, i)
            elif name.endswith(".csproj") or name.endswith(".fsproj"):
                for i, l in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    for m in re.finditer(r"net(?:coreapp)?(\d+\.\d+)", l if "TargetFramework" in l else ""):
                        add("dotnet", m.group(1), p, i)
            elif name == "global.json":
                v = ((json.loads(p.read_text()).get("sdk") or {}).get("version") or "")
                if v:
                    add("dotnet", ".".join(v.split(".")[:2]), p)
            elif name in (".nvmrc", ".node-version"):
                if m := re.match(r"v?(\d+)", p.read_text().strip()):
                    add("nodejs", m.group(1), p, 1)
            elif name == ".python-version":
                if m := re.match(r"(\d+\.\d+)", p.read_text().strip()):
                    add("python", m.group(1), p, 1)
            elif name == ".ruby-version":
                if m := re.match(r"(?:ruby-)?(\d+\.\d+)", p.read_text().strip()):
                    add("ruby", m.group(1), p, 1)
            elif name == "dockerfile" or name.endswith(".dockerfile") or name.startswith("dockerfile."):
                for i, l in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?([\w./-]+):v?(\d+(?:\.\d+)?)", l, re.I)
                    if m and m.group(1).rsplit("/", 1)[-1] in IMAGES:
                        add(IMAGES[m.group(1).rsplit("/", 1)[-1]], m.group(2), p, i)
            elif name in ("serverless.yml", "serverless.yaml", "template.yml", "template.yaml"):
                for i, l in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    if m := LAMBDA.search(l):
                        add("aws-lambda", m.group(1).lower(), p, i)
        except (OSError, ValueError):
            continue
    return pins


def scan(ws: Path, osv_json: Path | None, target_rel, log) -> list[Finding]:
    items = []  # (product, version, path, line)
    if osv_json and osv_json.exists():
        for p in packages_from_osv(osv_json):
            prod = PACKAGES.get((p["ecosystem"], p["name"].lower()))
            if prod:
                items.append((prod, p["version"], target_rel(p["path"]), None))
    items += _runtime_pins(ws)
    if not items:
        return []
    cache_file = _cache_dir() / "endoflife.json"
    cache = _load(cache_file)
    out, seen = [], {}
    today = date.today().isoformat()
    for prod, version, path, line in items:
        releases = _product(prod, cache)
        if not releases:
            continue
        rel = _release(version, releases)
        if not rel or not rel["eol"] and not (rel.get("eolFrom") and rel["eolFrom"] <= today):
            continue
        key = (prod, rel["name"])
        if key in seen:  # one finding per product cycle, all places it is used
            if Location(path, line).key() not in {l.key() for l in seen[key].locations}:
                seen[key].locations.append(Location(path, line))
            continue
        newest = next((r for r in releases if not r["eol"]), None)
        since = rel.get("eolFrom") or "?"
        f = Finding(
            category="eol", rule_id=f"eol:{prod}:{rel['name']}",
            title=f"{prod} {rel['name']} is end of life (since {since})",
            severity="high", sources=["endoflife.date"], locations=[Location(path, line)],
            description=(f"{prod} {rel['name']} no longer receives security fixes, so every new "
                         f"vulnerability stays open. Move to a supported release"
                         + (f" such as {newest['name']}" if newest else "") + "."),
            references=[f"https://endoflife.date/{prod}"],
            fix=f"Upgrade to {prod} {newest['name']}" if newest else None,
        )
        seen[key] = f
        out.append(f)
    cache_file.write_text(json.dumps(cache))
    return out
