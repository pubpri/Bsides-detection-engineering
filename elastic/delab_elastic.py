#!/usr/bin/env python3
"""Validate the Detection-Engineering lab's Elastic queries against the real
BsidesLab data (the same pickled events the first guide was validated on).

These are the KQL / EQL / ES|QL detections the instructor rebuilds in Kibana
AFTER the osquery / YARA / Suricata demo, so each one mirrors a live-demo
detection. KQL and EQL are evaluated for real (Elastic's own libraries);
ES|QL is checked with an independent Python computation (there is no in-process
ES|QL engine) and its syntax is the Elastic ES|QL dialect.

Run:  python3 delab_elastic.py          (prints PASS/FAIL + counts)
"""
import collections, json, os, pickle, sys
from datetime import datetime

import kql, eql

PKL = "/tmp"
LAB = (pickle.load(open(f"{PKL}/lab_events.pkl", "rb"))
       + pickle.load(open(f"{PKL}/suri_out.pkl", "rb"))
       + pickle.load(open(f"{PKL}/yara_events.pkl", "rb")))

def g(d, path, default=None):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return default
        d = d[p]
    return d

def ts(e):
    return datetime.fromisoformat(e["@timestamp"].replace("Z", "+00:00"))

# ---- KQL ------------------------------------------------------------------
def run_kql(q):
    ev = kql.get_evaluator(kql.parse(q))
    return [d for d in LAB if ev(d)]

# ---- EQL ------------------------------------------------------------------
_EQL = None
def eql_events():
    global _EQL
    if _EQL is None:
        out = []
        def flat(o):
            if isinstance(o, dict):
                return {k: flat(v) for k, v in o.items()}
            if isinstance(o, list) and len(o) == 1 and not isinstance(o[0], (dict, list)):
                return o[0]
            return o
        for d in sorted(LAB, key=lambda e: e["@timestamp"]):
            t = int(ts(d).timestamp() * 1000)
            fd = flat(d)
            for cat in (g(d, "event.category") or ["generic"]):
                out.append(eql.Event(cat, t, fd))
        _EQL = out
    return _EQL

def run_eql(q):
    with eql.parser.elasticsearch_syntax, eql.parser.ignore_missing_functions:
        parsed = eql.parse_query(q)
    res = []
    eng = eql.PythonEngine({"time_unit": 1000})
    eng.add_query(parsed)
    eng.add_output_hook(lambda out: res.append([e.data for e in getattr(out, "events", out) if e is not None]))
    eng.stream_events(eql_events())
    return res

# ---- ES|QL (independent python compute) -----------------------------------
def grp(keys, aggs, where=None, having=None, sort=None, limit=None):
    G = collections.OrderedDict()
    for d in LAB:
        if where and not where(d):
            continue
        k = tuple(g(d, x) for x in keys)
        if any(v is None for v in k):
            continue
        G.setdefault(k, []).append(d)
    rows = []
    for k, ds in G.items():
        r = dict(zip(keys, k))
        for n, fn in aggs.items():
            r[n] = fn(ds)
        rows.append(r)
    if having: rows = [r for r in rows if having(r)]
    if sort:   rows.sort(key=sort)
    return rows[:limit] if limit else rows

# ===========================================================================
# The catalogue: (id, scenario, layer, lang, query, runner, expect-predicate)
# ===========================================================================
KQL = [
 ("DK-CF-runmru","ClickFix","process/registry",
  'event.code:"13" and registry.path:*RunMRU* and registry.data.strings:(*powershell* or *iex* or *http*)'),
 ("DK-CF-ps","ClickFix","process",
  'event.code:"1" and process.parent.name:"explorer.exe" and process.name:"powershell.exe" and process.command_line:*robot*'),
 ("DK-CF-proxy","ClickFix","network",
  'event.module:"proxy" and user_agent.original:*WindowsPowerShell* and url.path:*.ps1'),
 ("DK-SC-mshta","SideCopy","process",
  'event.code:"1" and process.name:"mshta.exe"'),
 ("DK-SC-autorun","SideCopy/ClickFix","persistence",
  'event.code:"13" and registry.path:*CurrentVersion\\\\Run\\\\* and registry.data.strings:(*\\\\AppData\\\\* or *Users\\\\Public*)'),
 ("DK-AX-svchost","ARTEX/BA","process",
  'process.name:"svchost.exe" and not process.executable:*System32* and event.category:"process"'),
 ("DK-AX-webshell","ARTEX","file",
  'event.code:"11" and file.path:*zzartx*'),
 ("DK-AX-account","ARTEX","identity",
  'event.code:"4720"'),
 ("DK-AX-imgload","ARTEX/BA","process",
  'event.code:"7" and dll.code_signature.exists:false'),
 ("DK-AX-canary","ARTEX","network",
  'event.dataset:"iis.access" and url.path:"/zzz-nonexistent-xyz123"'),
 ("DK-AX-ua","ARTEX","network",
  'event.dataset:"iis.access" and user_agent.original:(*artex* or *spa-api-recon*)'),
 ("DK-YARA","cross","file",
  'event.module:"yara" and event.action:"yara-match"'),
 ("DK-SURICATA","cross","network",
  'event.module:"suricata" and event.kind:"alert"'),
]

EQLQ = [
 ("DE-CF-chain","ClickFix","process",
  'sequence by host.name with maxspan=2m\n'
  '  [registry where event.code == "13" and registry.path : "*\\\\RunMRU\\\\*" and registry.data.strings : ("*powershell*","*mshta*","*http*")]\n'
  '  [process where event.code == "1" and process.parent.name == "explorer.exe" and process.name : ("powershell.exe","pwsh.exe","mshta.exe")]\n'
  '  [network where event.code == "3" and process.name : ("powershell.exe","pwsh.exe")]'),
 ("DE-SC-chain","SideCopy","process",
  'sequence by host.name with maxspan=10m\n'
  '  [file where file.path : "C:\\\\Users\\\\Public\\\\*"]\n'
  '  [process where process.name in ("issas.exe","quick.exe")]\n'
  '  [network where destination.ip == "164.68.102.44"]'),
 ("DE-AX-webshell","ARTEX","process",
  'process where event.code == "1" and process.parent.name : ("w3wp.exe","php-cgi.exe","httpd.exe","nginx.exe") '
  'and process.name : ("cmd.exe","powershell.exe","net.exe","curl.exe") and not process.command_line : "*magick.exe*"'),
 ("DE-AX-sideload","ARTEX/BA","process",
  'sequence by host.name with maxspan=15m\n'
  '  [process where event.code == "1" and process.parent.name == "wsmprovhost.exe" and process.name == "curl.exe"]\n'
  '  [process where event.code == "1" and process.name == "svchost.exe" and not process.executable : "C:\\\\Windows\\\\System32\\\\*"]\n'
  '  [library where dll.code_signature.exists == false]'),
]

ESQL = [
 ("DS-SURICATA","cross","network",
  'FROM bsideslab\n| WHERE event.module == "suricata" AND event.kind == "alert"\n'
  '| STATS alerts = COUNT(*), sources = COUNT_DISTINCT(source.ip) BY rule.id, rule.name\n| SORT rule.id',
  lambda: grp(["rule.id","rule.name"],
              {"alerts":len,"sources":lambda ds:len({g(d,"source.ip") for d in ds})},
              where=lambda d: g(d,"event.module")=="suricata" and g(d,"event.kind")=="alert",
              sort=lambda r:r["rule.id"])),
 ("DS-YARA","cross","file",
  'FROM bsideslab\n| WHERE event.module == "yara" AND event.action == "yara-match"\n'
  '| STATS hits = COUNT(*) BY rule.name\n| SORT hits DESC',
  lambda: grp(["rule.name"], {"hits":len},
              where=lambda d: g(d,"event.module")=="yara" and g(d,"event.action")=="yara-match",
              sort=lambda r:-r["hits"])),
 ("DS-AX-recon","ARTEX","network",
  'FROM bsideslab\n| WHERE event.dataset == "iis.access"\n'
  '| STATS requests = COUNT(*), errors = COUNT(CASE(http.response.status_code >= 400, 1, NULL)),\n'
  '        paths = COUNT_DISTINCT(url.path) BY source.ip\n| WHERE requests >= 50\n| SORT errors DESC',
  lambda: [r for r in grp(["source.ip"],
              {"requests":len,
               "errors":lambda ds:sum(1 for d in ds if (g(d,"http.response.status_code") or 0)>=400),
               "paths":lambda ds:len({g(d,"url.path") for d in ds})},
              where=lambda d: g(d,"event.dataset")=="iis.access",
              having=lambda r:r["requests"]>=50, sort=lambda r:-r["errors"])]),
]

def main():
    results=[]; pf=0
    print("== KQL ==")
    for i,sc,layer,q in KQL:
        try:
            n=len(run_kql(q)); ok=n>0
            print(f"  {'PASS' if ok else 'FAIL'} {i:14s} {n:5d}  [{layer}] {sc}")
            pf+=0 if ok else 1
            results.append({"id":i,"lang":"kql","scenario":sc,"layer":layer,"query":q,"count":n})
        except Exception as e:
            print(f"  FAIL {i:14s} ERROR {e}"); pf+=1
    print("== EQL ==")
    for i,sc,layer,q in EQLQ:
        try:
            r=run_eql(q); n=len(r); ok=n>0
            print(f"  {'PASS' if ok else 'FAIL'} {i:14s} {n:5d}  [{layer}] {sc}")
            pf+=0 if ok else 1
            results.append({"id":i,"lang":"eql","scenario":sc,"layer":layer,"query":q,"count":n})
        except Exception as e:
            print(f"  FAIL {i:14s} ERROR {e}"); pf+=1
    print("== ES|QL (python compute) ==")
    for i,sc,layer,q,fn in ESQL:
        try:
            rows=fn(); n=len(rows); ok=n>0
            print(f"  {'PASS' if ok else 'FAIL'} {i:14s} {n:5d} rows  [{layer}] {sc}")
            pf+=0 if ok else 1
            results.append({"id":i,"lang":"esql","scenario":sc,"layer":layer,"query":q,"rows":n,"sample":rows[:5]})
        except Exception as e:
            print(f"  FAIL {i:14s} ERROR {e}"); pf+=1
    json.dump(results, open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"delab_elastic_validated.json"),"w"), indent=2, default=str)
    print(f"\nRESULT: {len(results)-pf} passed, {pf} failed")
    sys.exit(1 if pf else 0)

if __name__ == "__main__":
    main()
