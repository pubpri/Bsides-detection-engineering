#!/usr/bin/env python3
"""Build the BsidesLab correlation rules (Kibana 8.15 import format).

4 KQL Threshold rules  - "N different attack stages on one host" (cardinality)
5 EQL Event Correlation - the ordered attack chain per scenario
Output: bsideslab_rules.ndjson (Security -> Rules -> Import) + rules.json (for docs/validation)
"""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
IDX = ["bsideslab"]
LOOKBACK = "now-30d"        # lab data is historical; tighten to now-6m in production

def T(tactic_id, tactic, tech_id, tech, sub=None):
    t = {"framework": "MITRE ATT&CK",
         "tactic": {"id": tactic_id, "name": tactic, "reference": f"https://attack.mitre.org/tactics/{tactic_id}/"},
         "technique": [{"id": tech_id, "name": tech, "reference": f"https://attack.mitre.org/techniques/{tech_id}/"}]}
    if sub:
        sid, sname = sub
        t["technique"][0]["subtechnique"] = [{"id": sid, "name": sname,
            "reference": f"https://attack.mitre.org/techniques/{sid.replace('.', '/')}/"}]
    return t

def base(rule_id, name, desc, severity, risk, tags, threat, fps, note):
    return {"rule_id": rule_id, "name": name, "description": desc, "severity": severity,
            "risk_score": risk, "index": IDX, "interval": "5m", "from": LOOKBACK,
            "enabled": True, "author": ["BSidesLab"], "max_signals": 100, "version": 1,
            "tags": ["BsidesLab"] + tags, "threat": threat, "false_positives": fps, "note": note}

RULES = []

# ------------------------------------------------------------------ KQL threshold correlations
CF_KQL = r'''(event.code:"13" and registry.path:*RunMRU* and registry.data.strings:(*powershell* or *mshta* or *iex* or *iwr* or *http*))
or (event.code:"1" and process.parent.name:"explorer.exe" and process.name:("powershell.exe" or "pwsh.exe") and process.command_line:(*-w* or *-nop* or *iex* or *iwr*))
or (event.code:"3" and process.name:("powershell.exe" or "pwsh.exe") and not destination.ip:(10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16 or 127.0.0.0/8))
or (event.code:"13" and registry.path:*CurrentVersion\\Run\\* and registry.data.strings:*\\AppData\\*)
or (event.code:"22" and dns.question.name:("cdn-update-sync.example" or "verify-cloudcheck.example" or "upload-backup.example"))'''
RULES.append(dict(base("bsideslab-cf-corr-kql", "BsidesLab - ClickFix multi-stage activity on one host",
  "Three or more different ClickFix stages on the same host: Win+R (RunMRU) PowerShell entry, Explorer-launched PowerShell, PowerShell talking to the internet, an AppData autorun, or a lookup of the campaign domains.",
  "high", 73, ["ClickFix", "Correlation", "KQL"],
  [T("TA0002", "Execution", "T1204", "User Execution", ("T1204.004", "Malicious Copy and Paste")),
   T("TA0002", "Execution", "T1059", "Command and Scripting Interpreter", ("T1059.001", "PowerShell"))],
  ["An admin running a one-off PowerShell command from Win+R (only 1-2 stages; the cardinality of 3 filters it out)."],
  "Group: host.name. Fires when >= 3 distinct event.code values match (Sysmon 1/3/13/22). Pivot: RunMRU value, PowerShell command line, destination IP."),
  type="threshold", language="kuery", query=CF_KQL,
  threshold={"field": ["host.name"], "value": 1, "cardinality": [{"field": "event.code", "value": 3}]}))

SC_KQL = r'''(event.code:"1" and process.name:"mshta.exe" and process.command_line:*http*)
or (event.code:"11" and file.path:(*.pdf.lnk or *.xlam or *\\Users\\Public\\*))
or (event.code:"1" and process.executable:*\\Users\\Public\\*)
or (event.code:"13" and registry.path:*CurrentVersion\\Run\\* and registry.data.strings:*\\Users\\Public\\*)
or (event.code:"1" and process.parent.name:("EXCEL.EXE" or "WINWORD.EXE" or "POWERPNT.EXE") and process.name:("powershell.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe"))
or (event.code:"1" and process.name:*.scr)
or (event.code:"3" and destination.ip:("164.68.102.44" or "204.44.124.134"))
or (event.code:"22" and dns.question.name:("revivelife.in" or "vmi1701584.contaboserver.net"))'''
RULES.append(dict(base("bsideslab-sc-corr-kql", "BsidesLab - SideCopy / APT36 multi-stage activity on one host",
  "Three or more different SideCopy/APT36 stages on the same host: mshta fetching a remote HTA, double-extension .pdf.lnk or .xlam on disk, a binary run from Users\\Public, Run-key persistence to Users\\Public, Office spawning a script host, a .scr executed, or contact with the AllaKore/Crimson C2.",
  "high", 73, ["SideCopy", "APT36", "Correlation", "KQL"],
  [T("TA0005", "Defense Evasion", "T1218", "System Binary Proxy Execution", ("T1218.005", "Mshta")),
   T("TA0002", "Execution", "T1204", "User Execution", ("T1204.002", "Malicious File")),
   T("TA0003", "Persistence", "T1547", "Boot or Logon Autostart Execution", ("T1547.001", "Registry Run Keys / Startup Folder"))],
  ["Users who legitimately download Excel add-ins (.xlam) - one stage only, filtered by the cardinality."],
  "Group: host.name. Fires when >= 3 distinct event.code values match. Covers both SideCopy (AllaKore) and APT36 (Crimson RAT via .xlam)."),
  type="threshold", language="kuery", query=SC_KQL,
  threshold={"field": ["host.name"], "value": 1, "cardinality": [{"field": "event.code", "value": 3}]}))

AX_KQL = r'''(event.code:"1" and process.parent.name:("w3wp.exe" or "php-cgi.exe" or "httpd.exe" or "nginx.exe" or "mysqld.exe") and process.name:("cmd.exe" or "powershell.exe" or "net.exe" or "net1.exe" or "curl.exe" or "whoami.exe") and not process.command_line:*magick*)
or (event.code:"11" and file.path:*zzartx*)
or event.code:"4720"
or (event.code:"1" and process.name:"svchost.exe" and not process.executable:(*\\System32\\* or *\\SysWOW64\\*))
or (event.code:"7" and dll.code_signature.exists:false)
or (event.code:"1" and process.name:"curl.exe" and process.parent.name:("wsmprovhost.exe" or "w3wp.exe" or "cmd.exe"))
or (event.code:"3" and destination.ip:("45.153.126.223" or "89.46.234.50" or "192.121.47.20" or "38.244.50.120"))
or (event.code:"22" and dns.question.name:("nginxmysql.com" or "sqlserver-sqlite.com" or "www.ddduuuppp.com"))'''
RULES.append(dict(base("bsideslab-ax-corr-kql", "BsidesLab - ARTEX / BLOODALCHEMY multi-stage activity on one host",
  "Three or more different ARTEX/BLOODALCHEMY stages on the same host: web server spawning a shell, the zzartx web shell written, a local account created, svchost.exe outside System32, an unsigned DLL loaded, curl from a remote/web session, or contact with BLOODALCHEMY C2.",
  "critical", 91, ["ARTEX", "BLOODALCHEMY", "Correlation", "KQL"],
  [T("TA0003", "Persistence", "T1505", "Server Software Component", ("T1505.003", "Web Shell")),
   T("TA0005", "Defense Evasion", "T1036", "Masquerading", ("T1036.005", "Match Legitimate Name or Location")),
   T("TA0005", "Defense Evasion", "T1574", "Hijack Execution Flow", ("T1574.002", "DLL Side-Loading"))],
  ["The web app's ImageMagick conversion (php-cgi -> cmd -> magick) is excluded explicitly."],
  "Group: host.name. Fires when >= 3 distinct event.code values match. Expect SRV-WEB-01 (web shell) and SRV-SQL-01 (BLOODALCHEMY)."),
  type="threshold", language="kuery", query=AX_KQL,
  threshold={"field": ["host.name"], "value": 1, "cardinality": [{"field": "event.code", "value": 3}]}))

AXW_KQL = r'''event.dataset:"iis.access" and not source.ip:"10.10.60.85" and (
  url.path:("/zzz-nonexistent-xyz123" or "/.git/config" or "/.env" or "/api/v1/debug" or *zzartx*)
  or user_agent.original:(*artex* or *spa-api-recon* or norma* or *scopeweaver*)
)'''
RULES.append(dict(base("bsideslab-ax-web-kql", "BsidesLab - ARTEX agentic web attack from one source",
  "20 or more requests from one source IP that carry ARTEX agent user-agents, the canary path, sensitive-file probes or the zzartx web-shell path.",
  "high", 73, ["ARTEX", "Correlation", "KQL", "Web"],
  [T("TA0043", "Reconnaissance", "T1595", "Active Scanning", ("T1595.002", "Vulnerability Scanning")),
   T("TA0006", "Credential Access", "T1110", "Brute Force", ("T1110.003", "Password Spraying"))],
  ["The authorised vulnerability scanner 10.10.60.85 is excluded by IP."],
  "Group: source.ip, threshold 20 requests. Expect 38.244.50.120 (agent ops host) and 205.214.59.31 (slow harvest)."),
  type="threshold", language="kuery", query=AXW_KQL,
  threshold={"field": ["source.ip"], "value": 20}))

# ------------------------------------------------------------------ EQL event correlation (ordered chains)
CF_EQL = r'''sequence by host.name with maxspan=2m
  [registry where event.code == "13" and registry.path : "*\\RunMRU\\*" and registry.data.strings : ("*powershell*","*mshta*","*http*")]
  [process where event.code == "1" and process.parent.name == "explorer.exe" and process.name : ("powershell.exe","pwsh.exe","mshta.exe")]
  [network where event.code == "3" and process.name : ("powershell.exe","pwsh.exe","mshta.exe") and
     not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]'''
EQLS = [
 ("bsideslab-cf-chain-eql", "BsidesLab - ClickFix: Win+R paste -> hidden PowerShell -> internet", "ClickFix",
  CF_EQL, "critical", 95,
  [T("TA0002", "Execution", "T1204", "User Execution", ("T1204.004", "Malicious Copy and Paste"))],
  ["Admin pasting a PowerShell command that only talks to internal hosts (excluded by the cidrmatch on the network step)."]),
 ("bsideslab-sc-chain-eql", "BsidesLab - SideCopy: drop in Users\\Public -> RAT -> AllaKore C2", "SideCopy",
  'sequence by host.name with maxspan=10m\n  [file where file.path : "C:\\\\Users\\\\Public\\\\*"]\n  [process where process.name in ("issas.exe","quick.exe")]\n  [network where destination.ip == "164.68.102.44"]',
  "critical", 95,
  [T("TA0011", "Command and Control", "T1219", "Remote Access Software")], []),
 ("bsideslab-apt36-chain-eql", "BsidesLab - APT36: .xlam -> Office spawns script host -> .scr runs", "APT36",
  'sequence by host.name with maxspan=30m\n  [file where event.code == "11" and file.path : "*.xlam*"]\n  [process where event.code == "1" and process.parent.name : ("EXCEL.EXE","WINWORD.EXE") and process.name : ("powershell.exe","cmd.exe","mshta.exe","wscript.exe")]\n  [process where event.code == "1" and process.name : "*.scr"]',
  "critical", 95,
  [T("TA0002", "Execution", "T1204", "User Execution", ("T1204.002", "Malicious File")),
   T("TA0002", "Execution", "T1059", "Command and Scripting Interpreter", ("T1059.005", "Visual Basic"))], []),
 ("bsideslab-ax-webshell-chain-eql", "BsidesLab - ARTEX: web shell written -> web server runs a shell -> account created", "ARTEX",
  'sequence by host.name with maxspan=2h\n  [file where event.code == "11" and file.path : "*zzartx*"]\n  [process where event.code == "1" and process.parent.name : ("w3wp.exe","php-cgi.exe") and process.name : ("cmd.exe","net.exe","curl.exe","powershell.exe") and not process.command_line : "*magick*"]\n  [iam where event.code == "4720"]',
  "critical", 99,
  [T("TA0003", "Persistence", "T1505", "Server Software Component", ("T1505.003", "Web Shell")),
   T("TA0003", "Persistence", "T1136", "Create Account", ("T1136.001", "Local Account"))], []),
 ("bsideslab-ba-sideload-chain-eql", "BsidesLab - BLOODALCHEMY: WinRM curl -> fake svchost -> unsigned DLL", "BLOODALCHEMY",
  'sequence by host.name with maxspan=15m\n  [process where event.code == "1" and process.parent.name == "wsmprovhost.exe" and process.name == "curl.exe"]\n  [process where event.code == "1" and process.name == "svchost.exe" and not process.executable : "C:\\\\Windows\\\\System32\\\\*"]\n  [library where dll.code_signature.exists == false]',
  "critical", 99,
  [T("TA0008", "Lateral Movement", "T1021", "Remote Services", ("T1021.006", "Windows Remote Management")),
   T("TA0005", "Defense Evasion", "T1574", "Hijack Execution Flow", ("T1574.002", "DLL Side-Loading"))], []),
]
for rid, name, scen, q, sev, risk, threat, fps in EQLS:
    RULES.append(dict(base(rid, name, f"Ordered {scen} attack chain on one host (EQL sequence).", sev, risk,
        [scen, "Correlation", "EQL"], threat, fps, "Event Correlation rule. Each alert carries all events of the sequence."),
        type="eql", language="eql", query=q))

if __name__ == "__main__":
    json.dump(RULES, open(os.path.join(HERE, "rules.json"), "w"), indent=2)
    with open(os.path.join(HERE, "bsideslab_rules.ndjson"), "w") as f:
        for r in RULES:
            f.write(json.dumps(r) + "\n")
    print(f"wrote {len(RULES)} rules")
