"""Write the consolidated report: JSON (machine), SARIF (GitHub/IDE), Markdown (CI summary), HTML (people)."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .model import CATEGORIES, SEVERITIES, Finding

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def write_all(out: Path, meta: dict, findings: list[Finding]) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    data = {**meta, "findings": [f.to_dict() for f in findings]}
    (out / "report.json").write_text(json.dumps(data, indent=2, default=str))
    (out / "report.sarif").write_text(json.dumps(sarif(meta, findings), indent=2))
    (out / "summary.md").write_text(markdown(meta, findings))
    (out / "report.html").write_text(html_report(data))
    return {k: str(out / k) for k in ("report.html", "report.json", "report.sarif", "summary.md")}


# --------------------------------------------------------------------------- #
def sarif(meta: dict, findings: list[Finding]) -> dict:
    rules, results = {}, []
    for f in findings:
        if f.ignored or f.noise:
            continue
        rid = f.rule_id
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f.title[:200]},
                "fullDescription": {"text": (f.description or f.title)[:2000]},
                "helpUri": f.references[0] if f.references else None,
                "properties": {"security-severity": SARIF_SCORE[f.severity],
                               "tags": ["security", f.category, *f.cwe[:3]]},
            }
            if not rules[rid]["helpUri"]:
                del rules[rid]["helpUri"]
        locs = [l for l in f.locations if l.path] or []
        msg = f.title
        if f.fix:
            msg += f" (fixed in {f.fix})"
        if f.kev:
            msg += " [KNOWN EXPLOITED]"
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": l.path},
                "region": {"startLine": l.line or 1, **({"endLine": l.end_line} if l.end_line else {})},
            }} for l in locs[:5]] or [{"physicalLocation": {"artifactLocation": {"uri": "."}}}],
            "properties": {"priority": f.priority, "sources": f.sources, "kev": f.kev, "epss": f.epss,
                           "production": f.production},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hullcheck", "version": meta.get("version", "0"),
                                "informationUri": "https://github.com/", "rules": list(rules.values())}},
            "results": results,
        }],
    }


# --------------------------------------------------------------------------- #
def _loc(f: Finding) -> str:
    if not f.locations:
        return ""
    l = f.locations[0]
    s = l.path + (f":{l.line}" if l.line else "")
    if l.commit:
        s += f" (history {l.commit})"
    if len(f.locations) > 1:
        s += f" +{len(f.locations) - 1}"
    return s


def markdown(meta: dict, findings: list[Finding], top: int = 25) -> str:
    c = meta["counts"]
    sev = " · ".join(f"**{c['by_severity'][s]}** {s}" for s in SEVERITIES)
    lines = [
        f"## hullcheck: {meta['target']['name']}",
        "",
        f"{c['total']} findings to act on ({c['actions']} decisions): {sev}",
        "",
        f"- Known exploited (CISA KEV): **{c['kev']}**",
        f"- Malicious packages: **{c['malware']}**",
        f"- Disclosed in the last {meta['settings']['recent_days']} days: **{c['recent']}**",
        f"- Likely noise, hidden: {c['noise']} (dev-only packages, test code, low-impact advice)",
        f"- Ignored by config or triage: {c['ignored']}",
        "",
        "| Prio | Severity | Type | Finding | Where | Fix |",
        "|---:|---|---|---|---|---|",
    ]
    for f in [f for f in findings if not f.ignored and not f.noise][:top]:
        flags = (" 🔥KEV" if f.kev else "") + (" 🆕" if f.recent else "")
        lines.append(f"| {f.priority} | {f.severity} | {CATEGORIES.get(f.category, f.category)} | "
                     f"{f.title.replace('|', '/')}{flags} | `{_loc(f)}` | {f.fix or ''} |")
    plan = meta.get("upgrade_plan") or []
    if plan:
        lines += ["", f"### Upgrade plan ({len(plan)} packages)", "",
                  "| Package | Now | Upgrade to | Fixes | Worst |", "|---|---|---|---:|---|"]
        for p in plan[:15]:
            lines.append(f"| {p['ecosystem']}/{p['package']} | {p['version']} | {p['upgrade_to'] or '–'} | "
                         f"{p['fixes']}{' (+' + str(p['unfixed']) + ' unfixed)' if p['unfixed'] else ''} | "
                         f"{p['worst']}{' 🔥KEV' if p['kev'] else ''} |")
    lines += ["", "Tools: " + ", ".join(
        f"{t['name']} {t['version']} ({t['status']}{': ' + t['detail'] if t['status'] != 'ok' else ''})"
        for t in meta["tools"])]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
def html_report(data: dict) -> str:
    # Escape <, > and & so advisory text such as "<!--" or "<script>" cannot change
    # how the browser parses the surrounding <script> element.
    payload = (json.dumps(data, default=str)
               .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))
    title = html.escape(f"hullcheck · {data['target']['name']}")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", payload)


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--bg:#f7f7f5;--card:#fff;--ink:#1c1c1a;--mute:#6b6b66;--line:#e4e4df;
--critical:#b3261e;--high:#d9480f;--medium:#b08800;--low:#3b6ea8;--info:#7a7a74;--accent:#1f5f4a}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1d1d1b;--ink:#ecece8;--mute:#9a9a93;--line:#2e2e2b;
--critical:#ff6b61;--high:#ff8c4a;--medium:#e0b52d;--low:#79a8e0;--info:#9a9a93;--accent:#6cc4a1}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}
header{padding:28px 32px 8px}h1{margin:0;font-size:22px;font-weight:650}
.sub{color:var(--mute);margin-top:4px}.sub code{font-size:12px}
.wrap{padding:0 32px 48px;max-width:1400px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}
.card span{color:var(--mute);font-size:12px}
.card.alert b{color:var(--critical)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin:6px 0 2px}
.bar i{display:block}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:16px 0 10px}
.filters input[type=search]{flex:1;min-width:220px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)}
.chip{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:5px 11px;cursor:pointer;font-size:12.5px}
.chip[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mute);font-weight:600;background:var(--bg)}
tr.row{cursor:pointer}tr.row:hover{background:color-mix(in srgb,var(--accent) 6%,transparent)}
td.prio{font-variant-numeric:tabular-nums;font-weight:650;width:48px}
.sev{display:inline-block;min-width:64px;text-align:center;border-radius:5px;padding:1px 6px;font-size:12px;font-weight:600;color:#fff}
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.tag{display:inline-block;font-size:11px;border-radius:4px;padding:0 5px;margin-left:4px;border:1px solid var(--line);color:var(--mute)}
.tag.kev{border-color:var(--critical);color:var(--critical);font-weight:700}.tag.new{border-color:var(--accent);color:var(--accent)}
.tag.np{opacity:.8}
td.where{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mute);word-break:break-all;max-width:420px}
tr.detail td{background:var(--bg);font-size:13px}
tr.detail pre{white-space:pre-wrap;font:12.5px/1.5 system-ui;margin:6px 0;max-height:320px;overflow:auto}
tr.detail a{color:var(--accent)}
.muted{color:var(--mute)}
details.plan{margin:6px 0 4px}details.plan summary,details.tools summary{cursor:pointer;font-weight:600;padding:6px 0}
details.plan table{font-size:13px;margin-top:6px}
details.tools{margin-top:24px}details.tools table{font-size:13px}
.ignored td{opacity:.5}
</style></head><body>
<header><h1 id="h"></h1><div class="sub" id="sub"></div></header>
<div class="wrap">
<div class="cards" id="cards"></div>
<details class="plan" id="plan" open><summary id="plansum"></summary><div id="plantab"></div></details>
<div class="filters" id="filters"><input type="search" id="q" placeholder="Search package, CVE, file, rule…"></div>
<table><thead><tr><th>Prio</th><th>Severity</th><th>Finding</th><th>Type</th><th>Where</th><th>Fix</th><th>Found by</th></tr></thead><tbody id="rows"></tbody></table>
<p class="muted" id="shown"></p>
<details class="tools"><summary>Scanners and data sources</summary><div id="tools"></div></details>
</div>
<script>
const D=__DATA__;
const SEV=["critical","high","medium","low","info"];
const CAT={malware:"Malicious package",dependency:"Dependency",secret:"Secret",code:"Code (SAST)",iac:"Infra / config",ci:"CI/CD",license:"License",eol:"End of life",domain:"Domain / web"};
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const c=D.counts;
document.getElementById("h").textContent="Security report · "+D.target.name;
document.getElementById("sub").innerHTML=esc(D.generated)+(D.target.git&&D.target.git.commit?` · <code>${esc(D.target.git.branch)}@${esc(D.target.git.commit.slice(0,10))}</code>`:"")+` · ${esc(D.target.files)} files scanned in ${esc(D.duration_s)} s`;
const bar=`<div class="bar">${SEV.map(s=>c.by_severity[s]?`<i style="flex:${c.by_severity[s]};background:var(--${s})"></i>`:"").join("")}</div>`;
document.getElementById("cards").innerHTML=[
 [c.total,"to act on"+bar],
 [c.actions,"decisions (one upgrade fixes a whole package)"],
 [c.by_severity.critical+c.by_severity.high,"critical + high",c.by_severity.critical>0],
 [c.kev,"known exploited (CISA KEV)",c.kev>0],
 [c.malware,"malicious packages",c.malware>0],
 [c.recent,`disclosed last ${D.settings.recent_days} days`],
 [c.noise,"likely noise, hidden"],
 [c.fixable,"dependency fixes available"],
].map(([n,l,a])=>`<div class="card${a?" alert":""}"><b>${n}</b><span>${l}</span></div>`).join("");
const state={sev:new Set(),cat:new Set(),prod:false,kev:false,recent:false,ignored:false,noise:false,q:""};
const F=document.getElementById("filters");
function chip(label,on){const b=document.createElement("button");b.className="chip";b.textContent=label;b.setAttribute("aria-pressed","false");b.onclick=()=>{on();b.setAttribute("aria-pressed",b.getAttribute("aria-pressed")==="true"?"false":"true");render()};F.appendChild(b)}
const tog=(set,v)=>set.has(v)?set.delete(v):set.add(v);
SEV.forEach(s=>c.by_severity[s]&&chip(`${s} ${c.by_severity[s]}`,()=>tog(state.sev,s)));
Object.entries(c.by_category).forEach(([k,n])=>chip(`${CAT[k]||k} ${n}`,()=>tog(state.cat,k)));
chip("production only",()=>state.prod=!state.prod);
chip("KEV",()=>state.kev=!state.kev);
chip("recent",()=>state.recent=!state.recent);
if(c.noise)chip(`show likely noise ${c.noise}`,()=>state.noise=!state.noise);
if(c.ignored)chip(`show ignored ${c.ignored}`,()=>state.ignored=!state.ignored);
document.getElementById("q").oninput=e=>{state.q=e.target.value.toLowerCase();render()};
function where(f){if(!f.locations.length)return"";const l=f.locations[0];let s=l.path+(l.line?":"+l.line:"");if(l.commit)s+=` (history ${l.commit})`;if(f.locations.length>1)s+=` +${f.locations.length-1}`;return s}
function detail(f){
 const refs=f.references.map(r=>`<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r.replace(/^https?:\/\//,"").slice(0,90))}</a>`).join("<br>");
 const facts=[f.ids.length>1?"IDs: "+f.ids.join(", "):"",f.package?`Package: ${f.ecosystem}/${f.package} ${f.version||""}`:"",
  f.fixed_versions.length?"Fixed in: "+f.fixed_versions.join(", ")+(f.fix?` (upgrade to ${f.fix})`:""):(f.category==="dependency"?"No fixed version published yet":""),
  f.kev?`In CISA KEV since ${f.kev_added||"?"}: exploited in the wild`:"",
  f.epss!=null?`EPSS ${(f.epss*100).toFixed(2)}% chance of exploitation in 30 days (percentile ${Math.round((f.epss_percentile||0)*100)})`:"",
  f.published?"Published: "+f.published.slice(0,10):"",f.cwe.length?"CWE: "+f.cwe.join(", "):"",
  f.production?"":"Only in tests/examples/docs/tooling",f.dev_only?"Only a development/test dependency":"",
  f.noise?"Likely noise: "+f.noise:"",f.ignored?"Ignored: "+f.ignored:""].filter(Boolean);
 const locs=f.locations.slice(0,20).map(l=>esc(l.path+(l.line?":"+l.line:"")+(l.commit?" @"+l.commit:""))).join("<br>");
 return `<tr class="detail"><td></td><td colspan="6"><div>${facts.map(esc).join(" · ")}</div><pre>${esc(f.description).slice(0,3000)}</pre><div class="muted" style="font:12px ui-monospace,monospace">${locs}</div><div style="margin-top:6px">${refs}</div></td></tr>`}
function render(){
 const rows=D.findings.filter(f=>(state.ignored||!f.ignored)&&(state.noise||!f.noise||f.ignored)&&(!state.sev.size||state.sev.has(f.severity))&&(!state.cat.size||state.cat.has(f.category))&&(!state.prod||f.production)&&(!state.kev||f.kev)&&(!state.recent||f.recent)&&(!state.q||JSON.stringify([f.title,f.ids,f.package,f.locations]).toLowerCase().includes(state.q)));
 const shown=rows.slice(0,1500);
 document.getElementById("rows").innerHTML=shown.map((f,i)=>`<tr class="row${f.ignored||f.noise?" ignored":""}" data-i="${D.findings.indexOf(f)}"><td class="prio">${f.priority}</td><td><span class="sev ${f.severity}">${f.severity}</span></td><td>${esc(f.title)}${f.kev?'<span class="tag kev">KEV</span>':""}${f.recent?'<span class="tag new">new</span>':""}${f.dev_only?'<span class="tag np">dev</span>':f.production?"":'<span class="tag np">non-prod</span>'}${f.noise?'<span class="tag np">noise</span>':""}</td><td>${CAT[f.category]||f.category}</td><td class="where">${esc(where(f))}</td><td>${esc(f.fix||"")}</td><td class="muted">${esc(f.sources.join(", "))}</td></tr>`).join("");
 document.getElementById("shown").textContent=`${rows.length} shown${rows.length>shown.length?" (first 1500 listed)":""}. Click a row for details.`}
document.getElementById("rows").onclick=e=>{const tr=e.target.closest("tr.row");if(!tr)return;const n=tr.nextElementSibling;if(n&&n.classList.contains("detail")){n.remove();return}tr.insertAdjacentHTML("afterend",detail(D.findings[+tr.dataset.i]))};
render();
const P=D.upgrade_plan||[];
document.getElementById("plansum").textContent=`Upgrade plan: ${P.length} packages, ${P.reduce((a,p)=>a+p.fixes,0)} advisories fixed by upgrading`;
let showAll=false;
function plan(){const rows=P.filter(p=>showAll||p.production).slice(0,showAll?999:40);
document.getElementById("plantab").innerHTML=`<table><tr><th>Prio</th><th>Package</th><th>Now</th><th>Upgrade to</th><th>Fixes</th><th>Worst</th><th>Where</th></tr>${rows.map(p=>`<tr><td class="prio">${p.priority}</td><td>${esc(p.ecosystem)}/<b>${esc(p.package)}</b>${p.kev?'<span class="tag kev">KEV</span>':""}${p.production?"":'<span class="tag np">non-prod</span>'}</td><td>${esc(p.version)}</td><td>${esc(p.upgrade_to||"no fix yet")}</td><td>${p.fixes}${p.unfixed?` <span class="muted">+${p.unfixed} unfixed</span>`:""}</td><td><span class="sev ${p.worst}">${p.worst}</span></td><td class="where">${esc(p.locations[0]||"")}${p.locations.length>1?" +"+(p.locations.length-1):""}</td></tr>`).join("")}</table><button class="chip" id="planall" style="margin-top:6px">${showAll?"production only":"show all "+P.length+" incl. tests/examples/tooling"}</button>`;
document.getElementById("planall").onclick=()=>{showAll=!showAll;plan()}}
plan();
document.getElementById("tools").innerHTML=`<table><tr><th>Tool</th><th>Version</th><th>Status</th><th>Time</th><th>Checks</th></tr>${D.tools.map(t=>`<tr><td>${esc(t.name)}</td><td>${esc(t.version)}</td><td>${esc(t.status)}: ${esc(t.detail)}</td><td>${esc(t.seconds)} s</td><td class="muted">${esc(t.purpose)}</td></tr>`).join("")}</table><p class="muted">Threat intel: CISA KEV catalog ${esc(D.intel.kev_catalog||"unavailable")} (${esc(D.intel.kev_count)} entries), FIRST EPSS, OSV.dev. Vulnerability databases are refreshed at every run.</p>`;
</script></body></html>
"""
