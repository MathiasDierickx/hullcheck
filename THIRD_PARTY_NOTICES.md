# Third-party notices

hullcheck's own code is licensed under Apache-2.0 (see `LICENSE`). The Docker image
bundles the unmodified tools and rules below. Each keeps its own license; the source
of every component is available at the linked location.

Only components whose license allows commercial use, including paid consulting and
services, are bundled. Rules or tools under the Commons Clause, the Semgrep Rules
License, the Elastic License or similar "no services" terms are deliberately left out.

| Component | Version | License | Source |
|---|---|---|---|
| Trivy | 0.77.0 | Apache-2.0 | https://github.com/aquasecurity/trivy |
| Grype | 0.122.1 | Apache-2.0 | https://github.com/anchore/grype |
| OSV-Scanner | 2.7.1 | Apache-2.0 | https://github.com/google/osv-scanner |
| Gitleaks | 8.30.1 | MIT | https://github.com/gitleaks/gitleaks |
| Opengrep | 2.1.0 | LGPL-2.1 | https://github.com/opengrep/opengrep |
| GitLab SAST rules (language folders, `rules/gitlab`) | c2968c54 | MIT | https://gitlab.com/gitlab-org/security-products/sast-rules |
| GitLab SAST rules (`rules/lgpl`, derived from njsscan/mobsfscan) | c2968c54 | LGPL-3.0 | same repository |
| Checkov | 3.4.14 | Apache-2.0 | https://github.com/bridgecrewio/checkov |
| zizmor | 1.33.1 | MIT | https://github.com/zizmorcore/zizmor |
| nuclei | 3.11.1 | MIT | https://github.com/projectdiscovery/nuclei |
| subfinder | 2.17.0 | MIT | https://github.com/projectdiscovery/subfinder |
| httpx | 1.13.1 | MIT | https://github.com/projectdiscovery/httpx |
| testssl.sh | 3.2.5 | GPL-2.0 (run as a separate program; unmodified source at the tag linked) | https://github.com/testssl/testssl.sh/tree/v3.2.5 |
| checkdmarc | 6.0.4 | Apache-2.0 | https://github.com/domainaware/checkdmarc |
| hullcheck Opengrep rules (`/opt/hullcheck-rules/hullcheck`) | — | Apache-2.0 | this repository, `rules/` |
| Python | 3.13 | PSF-2.0 | https://www.python.org |
| Debian base image | slim | various (DFSG) | https://hub.docker.com/_/python |

The license texts of the rule sets ship inside the image under `/opt/hullcheck-rules/*/LICENSE`.
Opengrep (LGPL-2.1) and the LGPL-3.0 rules are used unmodified; their sources are at the links above.

**Left out on purpose:** the `rules/lgpl-cc` folder of GitLab sast-rules and the
`opengrep/opengrep-rules` repository (both LGPL-2.1 with the Commons Clause), and the
Semgrep Registry rule packs (Semgrep Rules License). You can still point hullcheck at
rules of your own choice with `--sast-rules`; you are then responsible for their license.

## Vulnerability and threat data fetched at run time

Not bundled; downloaded fresh on every scan.

| Data | Terms |
|---|---|
| Grype vulnerability database (NVD, GitHub Advisories, distro feeds) | Anchore, free to use; upstream terms apply |
| Trivy databases | Aqua Security, free to use; upstream terms apply |
| OSV.dev advisories | Per-source licenses, mostly CC-BY-4.0 (e.g. GitHub Advisory Database) and CC0 |
| CISA Known Exploited Vulnerabilities catalog | Public domain (CC0) |
| EPSS scores | FIRST.org: free to use, please cite "EPSS, FIRST.org" |
| OpenSSF malicious packages (through OSV.dev) | Apache-2.0 |
| Dependency license data from deps.dev (through OSV-Scanner) | Google Open Source Insights, CC-BY-4.0 |
| Maintainer advisories (GitHub repository security advisories, REST API) | GitHub API terms; the reviewed Advisory Database is CC-BY-4.0 |
| End-of-life data from endoflife.date | MIT |
| nuclei-templates (with `--domain`, updated each run into the cache) | MIT, https://github.com/projectdiscovery/nuclei-templates |
