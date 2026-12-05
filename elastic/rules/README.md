# BsidesLab correlation rules (Elastic Security 8.15)

Nine detection rules over the hunting lab's `bsideslab` index: one KQL **Threshold** correlation per scenario (several different attack stages on one host or from one IP), plus an ordered EQL **Event Correlation** chain per scenario.

Each query is generated from `bsideslab_rules.ndjson` and validated as follows:
- **Rule format:** checked against Kibana 8.15's detections API schema.
- **Query syntax:** KQL checked with Elastic's KQL grammar; EQL checked with the Elasticsearch EQL dialect.
- **Results:** each rule was run over the lab data the way Kibana runs it, and alerts on exactly the hosts listed.

## Option A: import all 9 rules at once

1. Kibana → **Security → Rules → Detection rules (SIEM) → Import rules**.
2. Choose `bsideslab_rules.ndjson` → **Import**.
3. The rules are created already enabled.

Before importing, check them against the live data from the hunting lab folder:

```bash
python3 /path/to/Bsides-detection-engineering/elastic/rules/validate_rules_live.py   # expect RESULT: 9 passed
```

## Option B: create them by hand

Kibana → **Security → Rules → Detection rules (SIEM) → Create new rule**. On every rule:
- **Index patterns:** delete the defaults and add `bsideslab`.
- **Schedule:** Runs every `5m`, Additional look-back time `720` hours (30 days). The lab data is historical; in production use a few minutes.

| Rule | Type | Severity / risk | Expected alerts |
|---|---|---|---|
| ClickFix multi-stage activity on one host | Threshold (KQL) | high / 73 | WS-FIN-07 (4 stages). Silent on WS-IT-01 (admin one-liner, 2) and WS-HR-03 (lure visit only, 1). |
| SideCopy / APT36 multi-stage activity on one host | Threshold (KQL) | high / 73 | WS-GOV-01 (SideCopy, 5 stages) and WS-GOV-02 (APT36, 3 stages). |
| ARTEX / BLOODALCHEMY multi-stage activity on one host | Threshold (KQL) | critical / 91 | SRV-WEB-01 (web shell, 3 stages) and SRV-SQL-01 (BLOODALCHEMY, 4 stages). ImageMagick excluded. |
| ARTEX agentic web attack from one source | Threshold (KQL) | high / 73 | 38.244.50.120 (86 requests) and 205.214.59.31 (1,054). Authorised scanner 10.10.60.85 excluded. |
| ClickFix: Win+R paste -> hidden PowerShell -> internet | Event Correlation (EQL) | critical / 95 | 1 sequence on WS-FIN-07. Silent on WS-IT-01 (its connection is internal). |
| SideCopy: drop in Users\Public -> RAT -> AllaKore C2 | Event Correlation (EQL) | critical / 95 | 1 sequence on WS-GOV-01. |
| APT36: .xlam -> Office spawns script host -> .scr runs | Event Correlation (EQL) | critical / 95 | 1 sequence on WS-GOV-02. |
| ARTEX: web shell written -> web server runs a shell -> account created | Event Correlation (EQL) | critical / 99 | 1 sequence on SRV-WEB-01. |
| BLOODALCHEMY: WinRM curl -> fake svchost -> unsigned DLL | Event Correlation (EQL) | critical / 99 | 1 sequence on SRV-SQL-01. |

**Severity weighting:** the ordered EQL chains get critical (95–99), because the full sequence is very unlikely to be benign. The KQL stage correlations get high (73), or critical (91) for ARTEX, where the stages include a web shell and a new account.

## 1. BsidesLab - ClickFix multi-stage activity on one host

Three or more different ClickFix stages on the same host: Win+R (RunMRU) PowerShell entry, Explorer-launched PowerShell, PowerShell talking to the internet, an AppData autorun, or a lookup of the campaign domains.

- **Rule type:** Threshold
- **Custom query (KQL):**

```
(event.code:"13" and registry.path:*RunMRU* and registry.data.strings:(*powershell* or *mshta* or *iex* or *iwr* or *http*))
or (event.code:"1" and process.parent.name:"explorer.exe" and process.name:("powershell.exe" or "pwsh.exe") and process.command_line:(*-w* or *-nop* or *iex* or *iwr*))
or (event.code:"3" and process.name:("powershell.exe" or "pwsh.exe") and not destination.ip:(10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16 or 127.0.0.0/8))
or (event.code:"13" and registry.path:*CurrentVersion\\Run\\* and registry.data.strings:*\\AppData\\*)
or (event.code:"22" and dns.question.name:("cdn-update-sync.example" or "verify-cloudcheck.example" or "upload-backup.example"))
```

- **Group by:** `host.name`
- **Threshold:** `1`
- **Count (cardinality):** field `event.code`, unique values ≥ `3`
- **Severity / risk score:** high / 73
- **MITRE ATT&CK:** Execution → T1204.004; Execution → T1059.001
- **Expected alerts:** WS-FIN-07 (4 stages). Silent on WS-IT-01 (admin one-liner, 2) and WS-HR-03 (lure visit only, 1).
- **Tuning / false positives:** An admin running a one-off PowerShell command from Win+R (only 1-2 stages; the cardinality of 3 filters it out).

## 2. BsidesLab - SideCopy / APT36 multi-stage activity on one host

Three or more different SideCopy/APT36 stages on the same host: mshta fetching a remote HTA, double-extension .pdf.lnk or .xlam on disk, a binary run from Users\Public, Run-key persistence to Users\Public, Office spawning a script host, a .scr executed, or contact with the AllaKore/Crimson C2.

- **Rule type:** Threshold
- **Custom query (KQL):**

```
(event.code:"1" and process.name:"mshta.exe" and process.command_line:*http*)
or (event.code:"11" and file.path:(*.pdf.lnk or *.xlam or *\\Users\\Public\\*))
or (event.code:"1" and process.executable:*\\Users\\Public\\*)
or (event.code:"13" and registry.path:*CurrentVersion\\Run\\* and registry.data.strings:*\\Users\\Public\\*)
or (event.code:"1" and process.parent.name:("EXCEL.EXE" or "WINWORD.EXE" or "POWERPNT.EXE") and process.name:("powershell.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe"))
or (event.code:"1" and process.name:*.scr)
or (event.code:"3" and destination.ip:("164.68.102.44" or "204.44.124.134"))
or (event.code:"22" and dns.question.name:("revivelife.in" or "vmi1701584.contaboserver.net"))
```

- **Group by:** `host.name`
- **Threshold:** `1`
- **Count (cardinality):** field `event.code`, unique values ≥ `3`
- **Severity / risk score:** high / 73
- **MITRE ATT&CK:** Defense Evasion → T1218.005; Execution → T1204.002; Persistence → T1547.001
- **Expected alerts:** WS-GOV-01 (SideCopy, 5 stages) and WS-GOV-02 (APT36, 3 stages).
- **Tuning / false positives:** Users who legitimately download Excel add-ins (.xlam) - one stage only, filtered by the cardinality.

## 3. BsidesLab - ARTEX / BLOODALCHEMY multi-stage activity on one host

Three or more different ARTEX/BLOODALCHEMY stages on the same host: web server spawning a shell, the zzartx web shell written, a local account created, svchost.exe outside System32, an unsigned DLL loaded, curl from a remote/web session, or contact with BLOODALCHEMY C2.

- **Rule type:** Threshold
- **Custom query (KQL):**

```
(event.code:"1" and process.parent.name:("w3wp.exe" or "php-cgi.exe" or "httpd.exe" or "nginx.exe" or "mysqld.exe") and process.name:("cmd.exe" or "powershell.exe" or "net.exe" or "net1.exe" or "curl.exe" or "whoami.exe") and not process.command_line:*magick*)
or (event.code:"11" and file.path:*zzartx*)
or event.code:"4720"
or (event.code:"1" and process.name:"svchost.exe" and not process.executable:(*\\System32\\* or *\\SysWOW64\\*))
or (event.code:"7" and dll.code_signature.exists:false)
or (event.code:"1" and process.name:"curl.exe" and process.parent.name:("wsmprovhost.exe" or "w3wp.exe" or "cmd.exe"))
or (event.code:"3" and destination.ip:("45.153.126.223" or "89.46.234.50" or "192.121.47.20" or "38.244.50.120"))
or (event.code:"22" and dns.question.name:("nginxmysql.com" or "sqlserver-sqlite.com" or "www.ddduuuppp.com"))
```

- **Group by:** `host.name`
- **Threshold:** `1`
- **Count (cardinality):** field `event.code`, unique values ≥ `3`
- **Severity / risk score:** critical / 91
- **MITRE ATT&CK:** Persistence → T1505.003; Defense Evasion → T1036.005; Defense Evasion → T1574.002
- **Expected alerts:** SRV-WEB-01 (web shell, 3 stages) and SRV-SQL-01 (BLOODALCHEMY, 4 stages). ImageMagick excluded.
- **Tuning / false positives:** The web app's ImageMagick conversion (php-cgi -> cmd -> magick) is excluded explicitly.

## 4. BsidesLab - ARTEX agentic web attack from one source

20 or more requests from one source IP that carry ARTEX agent user-agents, the canary path, sensitive-file probes or the zzartx web-shell path.

- **Rule type:** Threshold
- **Custom query (KQL):**

```
event.dataset:"iis.access" and not source.ip:"10.10.60.85" and (
  url.path:("/zzz-nonexistent-xyz123" or "/.git/config" or "/.env" or "/api/v1/debug" or *zzartx*)
  or user_agent.original:(*artex* or *spa-api-recon* or norma* or *scopeweaver*)
)
```

- **Group by:** `source.ip`
- **Threshold:** `20`
- **Severity / risk score:** high / 73
- **MITRE ATT&CK:** Reconnaissance → T1595.002; Credential Access → T1110.003
- **Expected alerts:** 38.244.50.120 (86 requests) and 205.214.59.31 (1,054). Authorised scanner 10.10.60.85 excluded.
- **Tuning / false positives:** The authorised vulnerability scanner 10.10.60.85 is excluded by IP.

## 5. BsidesLab - ClickFix: Win+R paste -> hidden PowerShell -> internet

Ordered ClickFix attack chain on one host (EQL sequence).

- **Rule type:** Event Correlation, language EQL
- **EQL query:**

```
sequence by host.name with maxspan=2m
  [registry where event.code == "13" and registry.path : "*\\RunMRU\\*" and registry.data.strings : ("*powershell*","*mshta*","*http*")]
  [process where event.code == "1" and process.parent.name == "explorer.exe" and process.name : ("powershell.exe","pwsh.exe","mshta.exe")]
  [network where event.code == "3" and process.name : ("powershell.exe","pwsh.exe","mshta.exe") and
     not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
```

- **Severity / risk score:** critical / 95
- **MITRE ATT&CK:** Execution → T1204.004
- **Expected alerts:** 1 sequence on WS-FIN-07. Silent on WS-IT-01 (its connection is internal).
- **Tuning / false positives:** Admin pasting a PowerShell command that only talks to internal hosts (excluded by the cidrmatch on the network step).

## 6. BsidesLab - SideCopy: drop in Users\Public -> RAT -> AllaKore C2

Ordered SideCopy attack chain on one host (EQL sequence).

- **Rule type:** Event Correlation, language EQL
- **EQL query:**

```
sequence by host.name with maxspan=10m
  [file where file.path : "C:\\Users\\Public\\*"]
  [process where process.name in ("issas.exe","quick.exe")]
  [network where destination.ip == "164.68.102.44"]
```

- **Severity / risk score:** critical / 95
- **MITRE ATT&CK:** Command and Control → T1219
- **Expected alerts:** 1 sequence on WS-GOV-01.

## 7. BsidesLab - APT36: .xlam -> Office spawns script host -> .scr runs

Ordered APT36 attack chain on one host (EQL sequence).

- **Rule type:** Event Correlation, language EQL
- **EQL query:**

```
sequence by host.name with maxspan=30m
  [file where event.code == "11" and file.path : "*.xlam*"]
  [process where event.code == "1" and process.parent.name : ("EXCEL.EXE","WINWORD.EXE") and process.name : ("powershell.exe","cmd.exe","mshta.exe","wscript.exe")]
  [process where event.code == "1" and process.name : "*.scr"]
```

- **Severity / risk score:** critical / 95
- **MITRE ATT&CK:** Execution → T1204.002; Execution → T1059.005
- **Expected alerts:** 1 sequence on WS-GOV-02.

## 8. BsidesLab - ARTEX: web shell written -> web server runs a shell -> account created

Ordered ARTEX attack chain on one host (EQL sequence).

- **Rule type:** Event Correlation, language EQL
- **EQL query:**

```
sequence by host.name with maxspan=2h
  [file where event.code == "11" and file.path : "*zzartx*"]
  [process where event.code == "1" and process.parent.name : ("w3wp.exe","php-cgi.exe") and process.name : ("cmd.exe","net.exe","curl.exe","powershell.exe") and not process.command_line : "*magick*"]
  [iam where event.code == "4720"]
```

- **Severity / risk score:** critical / 99
- **MITRE ATT&CK:** Persistence → T1505.003; Persistence → T1136.001
- **Expected alerts:** 1 sequence on SRV-WEB-01.

## 9. BsidesLab - BLOODALCHEMY: WinRM curl -> fake svchost -> unsigned DLL

Ordered BLOODALCHEMY attack chain on one host (EQL sequence).

- **Rule type:** Event Correlation, language EQL
- **EQL query:**

```
sequence by host.name with maxspan=15m
  [process where event.code == "1" and process.parent.name == "wsmprovhost.exe" and process.name == "curl.exe"]
  [process where event.code == "1" and process.name == "svchost.exe" and not process.executable : "C:\\Windows\\System32\\*"]
  [library where dll.code_signature.exists == false]
```

- **Severity / risk score:** critical / 99
- **MITRE ATT&CK:** Lateral Movement → T1021.006; Defense Evasion → T1574.002
- **Expected alerts:** 1 sequence on SRV-SQL-01.
