# hullcheck

**One command. Every open-source security check. One report.**

Point hullcheck at a git repository and it runs a full set of proven open-source
scanners, merges what they find, ranks it by real-world risk and writes one
readable report. No accounts, no config, no code leaves your machine.

```sh
docker run --rm -v "$PWD:/src" -v hullcheck-cache:/cache ghcr.io/mathiasdierickx/hullcheck
```

That's it. Open `.hullcheck/report.html`.

Works with Docker on macOS, Linux and Windows, and in any CI that runs containers.
On Windows PowerShell use `${PWD}` instead of `$PWD`. The first run downloads the image
(about 1.8 GB) and the vulnerability databases; later runs reuse them and take a few minutes.

```
hullcheck · my-app · 23 findings to act on, 14 decisions (an upgrade fixes all advisories of a package at once)
  1 critical   6 high   12 medium   4 low   0 info
  3 disclosed in the last 30 days

Fix first:
  critical lodash 4.17.20: 3 advisories, upgrade to 4.17.21
           web/package-lock.json
  critical AWS Access Key
           deploy/settings.py:12
  high     Image user should not be 'root'
           Dockerfile  (+1 more)
  ...

(+61 likely noise hidden: dev-only packages, test code, low-impact advice; see the report or use --all)

Full report: ./.hullcheck/report.html
```

### Shorter: the wrapper

The wrappers run the same image, pull updates, and pass your `gh` login for GitHub's
higher API rate limit:

```sh
curl -fsSL https://raw.githubusercontent.com/MathiasDierickx/hullcheck/main/bin/hullcheck -o ~/.local/bin/hullcheck
chmod +x ~/.local/bin/hullcheck
hullcheck                      # scan the current repository
hullcheck ../other-repo --fail-on high
```

PowerShell: [bin/hullcheck.ps1](bin/hullcheck.ps1). Using `docker run` directly, update with
`docker pull ghcr.io/mathiasdierickx/hullcheck` and add `-e GITHUB_TOKEN` to pass a token.

## What it checks

| | Checks | Engine |
|---|---|---|
| Vulnerable dependencies | npm, pnpm, yarn, NuGet (also `.csproj` without lockfile), Maven, Gradle, pip, Poetry, uv, Pipenv, Go, Cargo, Composer, RubyGems, Pub, Swift, Conan, … | Grype + OSV-Scanner |
| Actively exploited and likely-exploited | CISA Known Exploited Vulnerabilities, FIRST EPSS score per CVE | Grype + live feeds |
| Newly disclosed | Advisories published in the last 30 days are flagged `new` | OSV.dev |
| Not yet public in databases | Advisories maintainers published on their GitHub repo that GitHub has not reviewed yet, so OSV, Grype and Trivy miss them (often for weeks) | GitHub API + deps.dev |
| Malicious packages | Typosquats and hijacked packages (OpenSSF malicious-packages feed) | OSV-Scanner |
| Secrets in code | API keys, tokens, private keys, connection strings | Trivy |
| Secrets in git history | Everything ever committed, even if deleted since | Gitleaks |
| Code issues (SAST) | Injection, deserialization, crypto, XSS, SSRF, path traversal… in C, C#, Go, Java, JavaScript/TypeScript, Kotlin, Python, Scala, Swift | Opengrep + GitLab SAST rules + hullcheck's own rules |
| Infrastructure as code | Terraform, Bicep, ARM, CloudFormation, Kubernetes, Helm, Dockerfiles | Trivy + Checkov |
| CI/CD pipelines | GitHub Actions injection, over-broad permissions, unpinned actions; Azure Pipelines, GitLab CI | zizmor + Checkov |
| Licenses | Commercial, non-standard, strong-copyleft and field-of-use licenses in dependencies (e.g. ApexCharts 4+, Hippocratic) | OSV-Scanner + deps.dev, Trivy |
| End-of-life software | Runtimes, frameworks and base images that no longer get security fixes (Go, .NET, Node, Python, Spring, Hibernate, Angular, Lambda runtimes, Docker `FROM` images…) | endoflife.date |
| SBOM | CycloneDX bill of materials | Trivy |

### Optional: domains (`--domain`)

Add `--domain example.com` (repeatable) to also check what an outsider sees. Only scan
domains you own or have written permission to test.

| Check | What | Engine |
|---|---|---|
| Subdomains | Passive discovery from certificate logs and DNS datasets | subfinder |
| E-mail spoofing | SPF, DMARC policy, MX STARTTLS, DNSSEC | checkdmarc |
| Live hosts | Which hosts answer over HTTP(S), titles, technology | httpx |
| HTTP headers | HSTS, CSP, clickjacking, nosniff, plain HTTP without redirect | hullcheck |
| Web exposures | Misconfigurations, exposed files and admin panels, subdomain takeover, known web CVEs; ~15,000 templates updated every run (intrusive, DoS, fuzzing and brute-force templates excluded) | nuclei |
| TLS | Protocols, ciphers, certificate chain and expiry, TLS vulnerabilities | testssl.sh |

```sh
# repository and its domains
docker run --rm -v "$PWD:/src" -v hullcheck-cache:/cache ghcr.io/mathiasdierickx/hullcheck --domain example.com
# only domains (the report lands in the mounted folder)
docker run --rm -v "$PWD:/src" -v hullcheck-cache:/cache ghcr.io/mathiasdierickx/hullcheck --domain-only --domain example.com
```

Options: `--no-subdomains`, `--max-hosts 25`, `--no-tls` (testssl.sh takes about a minute per host).
Domains can also be listed in `.hullcheck.toml` under `[scan] domains = ["example.com"]`.

Stack detection is automatic: each engine finds the manifests, lockfiles and source
files it understands. Vulnerability databases and threat feeds are downloaded fresh on
every run (cached in the `hullcheck-cache` volume), so a daily scan picks up advisories
published overnight without any code change.

## What you get

In `.hullcheck/` (kept out of `git status` automatically via `.git/info/exclude`):

| File | For |
|---|---|
| `report.html` | People. Self-contained page: summary, **upgrade plan** per package, filterable findings with details |
| `report.json` | Machines. All findings in one schema, independent of the tool that found them |
| `report.sarif` | GitHub code scanning, Azure DevOps, IDEs |
| `summary.md` | Pull-request comments and CI job summaries |
| `sbom.cdx.json` | CycloneDX SBOM |
| `raw/` | The original output of every tool |

How the noise is cut:

- **Tracked files only.** `node_modules`, build output and anything git-ignored is not scanned.
- **Merged.** The same advisory reported by two tools, or in ten lockfiles, is one finding.
  The same secret in 400 commits is one finding.
- **Ranked.** Priority combines severity, CISA KEV, EPSS, whether a fix exists, how new it is,
  and whether the code is production or tests/examples/docs/tooling.
- **Upgrade plan.** "Upgrade next to 16.4.5: fixes 19 advisories" instead of 19 separate rows.

## Options

```sh
hullcheck [repo] [--fail-on high] [--fail-on-production-only] [--all] [--offline] [--no-history]
          [--only grype,trivy] [--skip checkov] [--exclude 'docs/**'] [--sast-rules my-rules.yml]
          [--recent-days 14] [--out DIR] [--quiet]
          [--domain example.com ...] [--domain-only] [--no-subdomains] [--max-hosts 25] [--no-tls]
```

Exit code is `1` when `--fail-on` is set and an open finding (not counting likely noise)
reaches that severity. `--all` also shows and counts likely noise.

### Optional `.hullcheck.toml`

Zero config is the default. Add a file only to accept risks or tune the scan:

```toml
[scan]
fail_on = "high"
exclude = ["docs/**"]

[[ignore]]
id = "GHSA-xxxx-xxxx-xxxx"        # CVE, GHSA or rule id; globs allowed
reason = "Only used at build time"
until = "2027-03-31"              # expires, so it gets reviewed again
```

See [examples/hullcheck.toml](examples/hullcheck.toml).

## Less noise

Scanners report everything; most of it needs no action. hullcheck hides likely noise by
default and counts **decisions**, not advisories (one upgrade fixes every advisory of a package):

- packages only used for development or tests (read from `package-lock.json`, `pnpm-lock.yaml`,
  `yarn.lock` and Gradle lockfiles),
- findings only in tests, examples, docs, fixtures and tooling,
- low-severity advisories with no sign of exploitation (EPSS < 1%), and low-impact CI, IaC and license advice.

Known-exploited vulnerabilities, malware and secrets in current code are never hidden.
The report has a "show likely noise" switch; `--all` counts everything, and `--fail-on`
ignores noise unless `--all` is set.

### Triage with Claude Code

What is left needs judgement: is the vulnerable function called, is the secret real? The
Claude Code plugin in this repository reads the code per finding, records false positives in
`.hullcheck.toml` with a one-line reason (`by = "claude-triage"`, expiring after 90 days, so
they show up in review and in CI), and gives a short fix plan.

```text
/plugin marketplace add MathiasDierickx/hullcheck
/plugin install hullcheck@hullcheck
/hullcheck:triage
```

## CI

GitHub Actions:

```yaml
- uses: actions/checkout@v7
  with: { fetch-depth: 0, persist-credentials: false }
- id: scan
  uses: MathiasDierickx/hullcheck@v0.1.0
  with: { fail-on: high }
- if: always()
  uses: github/codeql-action/upload-sarif@v4
  with: { sarif_file: "${{ steps.scan.outputs.report-dir }}/report.sarif" }
```

`@v0.1.0` runs the image of that release (`ghcr.io/mathiasdierickx/hullcheck:0.1.0`), so CI
only changes when you bump the version; the vulnerability databases still update every run.
`@main` follows the latest image.

Full examples (pinned actions, daily schedule): [GitHub](examples/github-workflow.yml),
[Azure Pipelines](examples/azure-pipelines.yml), [GitLab CI](examples/gitlab-ci.yml).

## What leaves your machine

Your code never does. What hullcheck does send:

- **Downloads** of vulnerability databases (Grype, Trivy), the CISA KEV catalog and EPSS scores.
- **Package names and versions** to the OSV.dev and deps.dev APIs (OSV-Scanner: vulnerabilities
  and licenses). If your private package names are sensitive, use `--skip osv-scanner` or `--offline`.
- **Advisory ids** (CVE/GHSA) to OSV.dev and FIRST, to look up dates and exploit scores.
- **Repository names** of your dependencies to api.github.com, to read advisories maintainers
  published that are not in the public databases yet. The wrappers pass your `gh` login token
  (or `GITHUB_TOKEN`) for a higher rate limit; it goes only to GitHub.
- **Product names and versions** of runtimes and frameworks to endoflife.date.
- With `--domain`: the domain to passive subdomain sources (subfinder), and ordinary HTTP,
  DNS and TLS requests to the hosts themselves.

`--offline` uses only cached databases and sends nothing.

## Limits, honestly

- SAST covers the languages above; there are no bundled SAST rules for Rust, PHP or Ruby yet
  (their dependencies, secrets and IaC are covered).
- The scanner itself does not check reachability: a vulnerable function may never be called by
  your code. The [Claude Code triage](#triage-with-claude-code) does that per finding.
- The domain scan is passive and non-intrusive; it is no substitute for a penetration test.
- .NET transitive dependencies are only seen with a lockfile
  (`<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`) or after a build (`*.deps.json`).
- Secret detection is pattern-based: expect some false positives, and treat every true one as
  compromised. Rotate it; deleting the file does not remove it from history.

## Licensing

hullcheck is Apache-2.0. The image bundles only tools and rules whose licenses allow
commercial use, including paid consulting: Apache-2.0, MIT, LGPL, and GPL-2.0 for testssl.sh,
which runs as a separate, unmodified program. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for every component and what was left out
on purpose, and why.

## Building it yourself

```sh
docker build -t hullcheck .
docker run --rm -v "$PWD:/src" hullcheck
```

All tool versions are pinned at the top of the `Dockerfile`; downloads are checksum-verified.
