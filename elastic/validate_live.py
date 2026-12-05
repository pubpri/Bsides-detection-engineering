#!/usr/bin/env python3
"""BsidesLab Detection Engineering - LIVE Elastic validator.

Runs every query printed in the instructor guide against your running lab and
checks the result the guide promises (Part 5). Run it from the HUNTING lab's repo
folder (where its .env lives), after setup, before the session:
    python3 validate_live.py              (Linux/macOS)
    python validate_live.py               (Windows)
or, without Python on the host:
    docker compose run --rm -w /w -v "$PWD:/w" generator python validate_live.py --url http://es:9200
Options: --url http://localhost:9200 --user elastic --password <pw> (default: ELASTIC_PASSWORD from ./.env)
KQL is checked through its Elasticsearch DSL equivalent; EQL via _eql/search; ES|QL via _query; Lucene via query_string.
Stdlib only, Python 3.6+.
"""
import argparse, base64, json, os, sys, urllib.request, urllib.error

ITEMS = json.loads(r"""[
{
"id": "DK-CF-runmru",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"13\" and registry.path:*RunMRU* and registry.data.strings:(*powershell* or *iex* or *http*)",
"title": "ClickFix / process/registry",
"op": ">",
"n": 0,
"ref": 2,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "13"
}
},
{
"query_string": {
"fields": [
"registry.path"
],
"query": "*RunMRU*"
}
}
],
"should": [
{
"query_string": {
"fields": [
"registry.data.strings"
],
"query": "*http*"
}
},
{
"query_string": {
"fields": [
"registry.data.strings"
],
"query": "*iex*"
}
},
{
"query_string": {
"fields": [
"registry.data.strings"
],
"query": "*powershell*"
}
}
],
"minimum_should_match": 1
}
}
},
{
"id": "DK-CF-ps",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"1\" and process.parent.name:\"explorer.exe\" and process.name:\"powershell.exe\" and process.command_line:*robot*",
"title": "ClickFix / process",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "1"
}
},
{
"match": {
"process.parent.name": "explorer.exe"
}
},
{
"match": {
"process.name": "powershell.exe"
}
},
{
"query_string": {
"fields": [
"process.command_line"
],
"query": "*robot*"
}
}
]
}
}
},
{
"id": "DK-CF-proxy",
"lang": "kql",
"index": "bsideslab",
"query": "event.module:\"proxy\" and user_agent.original:*WindowsPowerShell* and url.path:*.ps1",
"title": "ClickFix / network",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.module": "proxy"
}
},
{
"query_string": {
"fields": [
"user_agent.original"
],
"query": "*WindowsPowerShell*"
}
},
{
"query_string": {
"fields": [
"url.path"
],
"query": "*.ps1"
}
}
]
}
}
},
{
"id": "DK-SC-mshta",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"1\" and process.name:\"mshta.exe\"",
"title": "SideCopy / process",
"op": ">",
"n": 0,
"ref": 3,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "1"
}
},
{
"match": {
"process.name": "mshta.exe"
}
}
]
}
}
},
{
"id": "DK-SC-autorun",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"13\" and registry.path:*CurrentVersion\\\\Run\\\\* and registry.data.strings:(*\\\\AppData\\\\* or *Users\\\\Public*)",
"title": "SideCopy/ClickFix / persistence",
"op": ">",
"n": 0,
"ref": 2,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "13"
}
},
{
"query_string": {
"fields": [
"registry.path"
],
"query": "*CurrentVersion\\\\Run\\\\*"
}
}
],
"should": [
{
"query_string": {
"fields": [
"registry.data.strings"
],
"query": "*Users\\\\Public*"
}
},
{
"query_string": {
"fields": [
"registry.data.strings"
],
"query": "*\\\\AppData\\\\*"
}
}
],
"minimum_should_match": 1
}
}
},
{
"id": "DK-AX-svchost",
"lang": "kql",
"index": "bsideslab",
"query": "process.name:\"svchost.exe\" and not process.executable:*System32* and event.category:\"process\"",
"title": "ARTEX/BA / process",
"op": ">",
"n": 0,
"ref": 2,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"process.name": "svchost.exe"
}
},
{
"match": {
"event.category": "process"
}
}
],
"must_not": [
{
"query_string": {
"fields": [
"process.executable"
],
"query": "*System32*"
}
}
]
}
}
},
{
"id": "DK-AX-webshell",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"11\" and file.path:*zzartx*",
"title": "ARTEX / file",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "11"
}
},
{
"query_string": {
"fields": [
"file.path"
],
"query": "*zzartx*"
}
}
]
}
}
},
{
"id": "DK-AX-account",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"4720\"",
"title": "ARTEX / identity",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "4720"
}
}
]
}
}
},
{
"id": "DK-AX-imgload",
"lang": "kql",
"index": "bsideslab",
"query": "event.code:\"7\" and dll.code_signature.exists:false",
"title": "ARTEX/BA / process",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.code": "7"
}
},
{
"match": {
"dll.code_signature.exists": false
}
}
]
}
}
},
{
"id": "DK-AX-canary",
"lang": "kql",
"index": "bsideslab",
"query": "event.dataset:\"iis.access\" and url.path:\"/zzz-nonexistent-xyz123\"",
"title": "ARTEX / network",
"op": ">",
"n": 0,
"ref": 7,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.dataset": "iis.access"
}
},
{
"match": {
"url.path": "/zzz-nonexistent-xyz123"
}
}
]
}
}
},
{
"id": "DK-AX-ua",
"lang": "kql",
"index": "bsideslab",
"query": "event.dataset:\"iis.access\" and user_agent.original:(*artex* or *spa-api-recon*)",
"title": "ARTEX / network",
"op": ">",
"n": 0,
"ref": 926,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.dataset": "iis.access"
}
}
],
"should": [
{
"query_string": {
"fields": [
"user_agent.original"
],
"query": "*artex*"
}
},
{
"query_string": {
"fields": [
"user_agent.original"
],
"query": "*spa\\-api\\-recon*"
}
}
],
"minimum_should_match": 1
}
}
},
{
"id": "DK-YARA",
"lang": "kql",
"index": "bsideslab",
"query": "event.module:\"yara\" and event.action:\"yara-match\"",
"title": "cross / file",
"op": ">",
"n": 0,
"ref": 33,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.module": "yara"
}
},
{
"match": {
"event.action": "yara-match"
}
}
]
}
}
},
{
"id": "DK-SURICATA",
"lang": "kql",
"index": "bsideslab",
"query": "event.module:\"suricata\" and event.kind:\"alert\"",
"title": "cross / network",
"op": ">",
"n": 0,
"ref": 323,
"resolve": null,
"sequence": false,
"dsl": {
"bool": {
"filter": [
{
"match": {
"event.module": "suricata"
}
},
{
"match": {
"event.kind": "alert"
}
}
]
}
}
},
{
"id": "DE-CF-chain",
"lang": "eql",
"index": "bsideslab",
"query": "sequence by host.name with maxspan=2m\n  [registry where event.code == \"13\" and registry.path : \"*\\\\RunMRU\\\\*\" and registry.data.strings : (\"*powershell*\",\"*mshta*\",\"*http*\")]\n  [process where event.code == \"1\" and process.parent.name == \"explorer.exe\" and process.name : (\"powershell.exe\",\"pwsh.exe\",\"mshta.exe\")]\n  [network where event.code == \"3\" and process.name : (\"powershell.exe\",\"pwsh.exe\")]",
"title": "ClickFix / process",
"op": ">",
"n": 0,
"ref": 2,
"resolve": null,
"sequence": true
},
{
"id": "DE-SC-chain",
"lang": "eql",
"index": "bsideslab",
"query": "sequence by host.name with maxspan=10m\n  [file where file.path : \"C:\\\\Users\\\\Public\\\\*\"]\n  [process where process.name in (\"issas.exe\",\"quick.exe\")]\n  [network where destination.ip == \"164.68.102.44\"]",
"title": "SideCopy / process",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": true
},
{
"id": "DE-AX-webshell",
"lang": "eql",
"index": "bsideslab",
"query": "process where event.code == \"1\" and process.parent.name : (\"w3wp.exe\",\"php-cgi.exe\",\"httpd.exe\",\"nginx.exe\") and process.name : (\"cmd.exe\",\"powershell.exe\",\"net.exe\",\"curl.exe\") and not process.command_line : \"*magick.exe*\"",
"title": "ARTEX / process",
"op": ">",
"n": 0,
"ref": 8,
"resolve": null,
"sequence": false
},
{
"id": "DE-AX-sideload",
"lang": "eql",
"index": "bsideslab",
"query": "sequence by host.name with maxspan=15m\n  [process where event.code == \"1\" and process.parent.name == \"wsmprovhost.exe\" and process.name == \"curl.exe\"]\n  [process where event.code == \"1\" and process.name == \"svchost.exe\" and not process.executable : \"C:\\\\Windows\\\\System32\\\\*\"]\n  [library where dll.code_signature.exists == false]",
"title": "ARTEX/BA / process",
"op": ">",
"n": 0,
"ref": 1,
"resolve": null,
"sequence": true
},
{
"id": "DS-SURICATA",
"lang": "esql",
"index": "bsideslab",
"query": "FROM bsideslab\n| WHERE event.module == \"suricata\" AND event.kind == \"alert\"\n| STATS alerts = COUNT(*), sources = COUNT_DISTINCT(source.ip) BY rule.id, rule.name\n| SORT rule.id",
"title": "cross / network",
"op": ">",
"n": 0,
"ref": 26,
"resolve": null,
"sequence": false
},
{
"id": "DS-YARA",
"lang": "esql",
"index": "bsideslab",
"query": "FROM bsideslab\n| WHERE event.module == \"yara\" AND event.action == \"yara-match\"\n| STATS hits = COUNT(*) BY rule.name\n| SORT hits DESC",
"title": "cross / file",
"op": ">",
"n": 0,
"ref": 12,
"resolve": null,
"sequence": false
},
{
"id": "DS-AX-recon",
"lang": "esql",
"index": "bsideslab",
"query": "FROM bsideslab\n| WHERE event.dataset == \"iis.access\"\n| STATS requests = COUNT(*), errors = COUNT(CASE(http.response.status_code >= 400, 1, NULL)),\n        paths = COUNT_DISTINCT(url.path) BY source.ip\n| WHERE requests >= 50\n| SORT errors DESC",
"title": "ARTEX / network",
"op": ">",
"n": 0,
"ref": 5,
"resolve": null,
"sequence": false
}
]""")


def env_pw():
    try:
        for line in open(".env", encoding="utf-8"):
            if line.startswith("ELASTIC_PASSWORD="):
                return line.split("=", 1)[1].strip()
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:9200")
    ap.add_argument("--user", default="elastic")
    ap.add_argument("--password", default=os.environ.get("ELASTIC_PASSWORD") or env_pw())
    ap.add_argument("--only", default="", help="comma-separated query IDs")
    a = ap.parse_args()
    if not a.password:
        sys.exit("No password: pass --password or run from the repo root where .env lives.")
    hdr = {"Content-Type": "application/json",
           "Authorization": "Basic " + base64.b64encode("{}:{}".format(a.user, a.password).encode()).decode()}

    def post(path, body):
        req = urllib.request.Request(a.url.rstrip("/") + path, data=json.dumps(body).encode(), headers=hdr, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError("HTTP {}: {}".format(e.code, e.read().decode()[:300]))

    def count_dsl(index, q):
        return post("/{}/_count".format(index), {"query": q})["count"]

    def run_eql(q, seq):
        r = post("/bsideslab/_eql/search", {"query": q, "size": 1000})
        h = r["hits"]
        return (len(h.get("sequences", [])) if seq else h["total"]["value"]), h

    def resolve(it):
        if it["resolve"] == "cf2_entity":
            cf2 = next(i for i in ITEMS if i["id"] == "CF2")
            _, h = run_eql(cf2["query"], False)
            eid = h["events"][0]["_source"]["process"]["entity_id"]
            return {"bool": {"filter": [{"term": {"process.parent.entity_id": eid}}]}}
        if it["resolve"] == "canary_flow":
            r = post("/bsideslab/_search", {"size": 1, "query": {"bool": {"filter": [
                {"term": {"event.module": "suricata"}}, {"term": {"rule.id": "9000101"}}]}}})
            fid = r["hits"]["hits"][0]["_source"]["suricata"]["eve"]["flow_id"]
            return {"bool": {"filter": [{"term": {"suricata.eve.flow_id": fid}}]}}

    only = set(x.strip() for x in a.only.split(",") if x.strip())
    passed = failed = 0
    for it in ITEMS:
        if only and it["id"] not in only:
            continue
        try:
            if it["lang"] == "kql":
                n = count_dsl(it["index"], resolve(it) if it["resolve"] else it["dsl"])
            elif it["lang"] == "eql":
                n, _ = run_eql(it["query"], it["sequence"])
            elif it["lang"] == "esql":
                n = len(post("/_query", {"query": it["query"]})["values"])
            else:
                n = count_dsl("bsideslab", {"query_string": {"query": it["query"], "allow_leading_wildcard": True}})
            ok = {"==": n == it["n"], ">": n > it["n"], ">=": n >= it["n"]}[it["op"]]
            exp = "{} {}".format(it["op"], it["n"]) + (" (lab build: {})".format(it["ref"]) if it.get("ref") is not None else "")
            print("  [{}] {:7} {:6} got {:<6} expected {:<26} {}".format("OK " if ok else "XX ", it["id"], it["lang"], n, exp, it["title"][:55]))
        except Exception as ex:
            ok = False
            print("  [XX ] {:7} {:6} ERROR {}".format(it["id"], it["lang"], ex))
        passed += ok
        failed += not ok
    print("\nRESULT: {} passed, {} failed ({} queries)".format(passed, failed, passed + failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
