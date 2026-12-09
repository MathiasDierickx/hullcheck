---
name: triage
description: Scan a repository with hullcheck and triage the security findings like a reviewer would — check in the code whether each vulnerable function, secret or flagged pattern is really reachable, dismiss false positives in .hullcheck.toml with a written reason, and hand back a short fix plan. Use for "/hullcheck:triage", "triage the security findings", "which of these vulnerabilities matter", "reduce the noise in the hullcheck report", "is this CVE reachable", "security scan with triage".
---

# hullcheck triage

hullcheck already removes the mechanical noise (duplicates, dev-only packages, test
code, low-impact advice). What is left needs judgement that only reading the code
gives: is the vulnerable function called, is the secret real, can user input reach
this line? You make that call per finding, write it down where the next scan sees
it, and report what really needs doing.

## 1. Get a fresh report

Use `.hullcheck/report.json` if it exists and is newer than the last commit
(`git log -1 --format=%ct` vs the file's mtime). Otherwise scan:

```sh
# bin/hullcheck if installed, otherwise the image directly
GITHUB_TOKEN=$(gh auth token 2>/dev/null) docker run --rm -e GITHUB_TOKEN \
  -v "$PWD:/src" -v hullcheck-cache:/cache ghcr.io/mathiasdierickx/hullcheck --quiet
```

The scan takes a few minutes: run it in the background and wait for it.

## 2. Pick what to triage

```sh
python3 - <<'EOF'
import json
r = json.load(open(".hullcheck/report.json"))
todo = [f for f in r["findings"] if not f.get("ignored") and not f.get("noise")]
print(r["counts"]["total"], "to act on,", r["counts"]["noise"], "hidden as noise")
for f in todo[:60]:
    l = f["locations"][0] if f["locations"] else {}
    print(f'{f["priority"]:3} {f["severity"]:8} {f["category"]:10} {f["rule_id"][:40]:40} '
          f'{(f.get("package") or "")[:30]:30} {l.get("path","")}:{l.get("line") or ""}')
EOF
```

Work in priority order. Group dependency findings by package: one upgrade fixes all
advisories of a package (see `upgrade_plan` in the report). Do at most ~40 items per
run and say how many are left.

## 3. Judge each finding

Read the code; do not judge from the title. Per category:

| Category | Check | Dismiss only when |
|---|---|---|
| dependency | Read the advisory (description, references) for the vulnerable function, option or input. Find who pulls the package in (`npm ls <pkg>`, `pnpm why <pkg>`, `yarn why`, `./gradlew dependencyInsight`, `dotnet list package --include-transitive`) and grep the code for the vulnerable API. | the vulnerable API or configuration is provably not used, or the package only runs at build time on trusted input |
| code (SAST) | Trace the flagged value back to its source. Is it user-controlled (request, file, message, env of another tenant)? Is it validated, escaped or parameterised on the way? | the value is a constant, or provably sanitised before this line |
| secret | Look at the value without printing it: placeholder, example, test fixture, local-only default, public key or client id? Is the file deployed? | it is not a credential that grants access anywhere (never dismiss a real one because it is old or in history: it must be rotated) |
| iac / ci | Is the resource internet-facing or handling sensitive data? Is the risk covered elsewhere (WAF, SCP, private subnet, branch protection)? | a concrete control elsewhere covers it; name that control |
| license | Is the package shipped to customers or only used internally / at build time? Is it dual-licensed? | the obligation does not apply to how it is used |
| eol / domain | Confirm the version or behaviour (`curl -sI`, `dig`, the lockfile). | the finding is factually wrong |

Never dismiss: anything marked KEV or malware, a real credential, or a finding you
could not verify. When an upgrade is a patch or minor bump, recommend the upgrade
instead of a dismissal, even if the code looks unaffected: it is cheaper than the
argument.

Verdicts:
- **confirmed** – real and reachable: keep it, write the concrete fix (version, code change, config).
- **dismissed** – false positive or not reachable, with evidence (file:line, command output).
- **unsure** – could not prove either way: keep it open and say what a human should check.

## 4. Record dismissals

Append one entry per dismissed finding to `.hullcheck.toml` in the repository root
(create it if missing; keep existing entries). The next scan, including CI, then shows
it as ignored with your reason, and it comes back for review when `until` passes.

```toml
[[ignore]]
id = "GHSA-xxxx-xxxx-xxxx"          # the finding's rule_id (or a CVE alias)
path = "packages/api/package.json"  # optional: limit to this location
reason = "Not reachable: only parse() is used (src/feed.ts:42); the advisory is about render()."
by = "claude-triage"
until = "YYYY-MM-DD"                # today + 90 days
```

Keep `reason` to one sentence with the evidence. Do not edit or remove entries a
human wrote.

## 5. Rescan and report

Rerun the scan so the counts reflect the triage, then answer in the user's language:

1. One line: how many findings were open, how many you confirmed, dismissed and left unsure.
2. A table of the **confirmed** items in fix order: what, where, the fix, effort (S/M/L).
3. The **unsure** items with the question a human must answer.
4. That dismissals are in `.hullcheck.toml` for review in the pull request, and expire on the `until` date.

Do not commit or push unless the user asks.
