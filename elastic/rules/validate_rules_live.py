#!/usr/bin/env python3
"""BsidesLab correlation rules - LIVE check against the hunting lab's Elasticsearch.

Runs each of the 9 rules the way Kibana would (Threshold = terms + cardinality
aggregation; EQL = _eql/search sequences) and checks which hosts/IPs would alert.
Run it from the HUNTING lab folder (where its .env lives), before importing the rules:

    python3 /path/to/Bsides-detection-engineering/elastic/rules/validate_rules_live.py

Options: --url http://localhost:9200 --user elastic --password <pw>
Python 3.6+, standard library only.
"""
import argparse, base64, json, os, sys, urllib.request, urllib.error

ITEMS = json.loads(r"""[
 {
  "id": "bsideslab-cf-corr-kql",
  "name": "BsidesLab - ClickFix multi-stage activity on one host",
  "type": "threshold",
  "query": "(event.code:\"13\" and registry.path:*RunMRU* and registry.data.strings:(*powershell* or *mshta* or *iex* or *iwr* or *http*))\nor (event.code:\"1\" and process.parent.name:\"explorer.exe\" and process.name:(\"powershell.exe\" or \"pwsh.exe\") and process.command_line:(*-w* or *-nop* or *iex* or *iwr*))\nor (event.code:\"3\" and process.name:(\"powershell.exe\" or \"pwsh.exe\") and not destination.ip:(10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16 or 127.0.0.0/8))\nor (event.code:\"13\" and registry.path:*CurrentVersion\\\\Run\\\\* and registry.data.strings:*\\\\AppData\\\\*)\nor (event.code:\"22\" and dns.question.name:(\"cdn-update-sync.example\" or \"verify-cloudcheck.example\" or \"upload-backup.example\"))",
  "expect": [
   "WS-FIN-07"
  ],
  "dsl": {
   "bool": {
    "should": [
     {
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
          "query": "*iwr*"
         }
        },
        {
         "query_string": {
          "fields": [
           "registry.data.strings"
          ],
          "query": "*mshta*"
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
     },
     {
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
         "bool": {
          "should": [
           {
            "query_string": {
             "fields": [
              "process.command_line"
             ],
             "query": "*\\-nop*"
            }
           },
           {
            "query_string": {
             "fields": [
              "process.command_line"
             ],
             "query": "*\\-w*"
            }
           },
           {
            "query_string": {
             "fields": [
              "process.command_line"
             ],
             "query": "*iex*"
            }
           },
           {
            "query_string": {
             "fields": [
              "process.command_line"
             ],
             "query": "*iwr*"
            }
           }
          ],
          "minimum_should_match": 1
         }
        }
       ],
       "should": [
        {
         "match": {
          "process.name": "powershell.exe"
         }
        },
        {
         "match": {
          "process.name": "pwsh.exe"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "3"
         }
        }
       ],
       "should": [
        {
         "match": {
          "process.name": "powershell.exe"
         }
        },
        {
         "match": {
          "process.name": "pwsh.exe"
         }
        }
       ],
       "must_not": [
        {
         "bool": {
          "should": [
           {
            "match": {
             "destination.ip": "10.0.0.0/8"
            }
           },
           {
            "match": {
             "destination.ip": "127.0.0.0/8"
            }
           },
           {
            "match": {
             "destination.ip": "172.16.0.0/12"
            }
           },
           {
            "match": {
             "destination.ip": "192.168.0.0/16"
            }
           }
          ],
          "minimum_should_match": 1
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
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
        },
        {
         "query_string": {
          "fields": [
           "registry.data.strings"
          ],
          "query": "*\\\\AppData\\\\*"
         }
        }
       ]
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "22"
         }
        }
       ],
       "should": [
        {
         "match": {
          "dns.question.name": "cdn-update-sync.example"
         }
        },
        {
         "match": {
          "dns.question.name": "upload-backup.example"
         }
        },
        {
         "match": {
          "dns.question.name": "verify-cloudcheck.example"
         }
        }
       ],
       "minimum_should_match": 1
      }
     }
    ],
    "minimum_should_match": 1
   }
  },
  "threshold": {
   "field": [
    "host.name"
   ],
   "value": 1,
   "cardinality": [
    {
     "field": "event.code",
     "value": 3
    }
   ]
  }
 },
 {
  "id": "bsideslab-sc-corr-kql",
  "name": "BsidesLab - SideCopy / APT36 multi-stage activity on one host",
  "type": "threshold",
  "query": "(event.code:\"1\" and process.name:\"mshta.exe\" and process.command_line:*http*)\nor (event.code:\"11\" and file.path:(*.pdf.lnk or *.xlam or *\\\\Users\\\\Public\\\\*))\nor (event.code:\"1\" and process.executable:*\\\\Users\\\\Public\\\\*)\nor (event.code:\"13\" and registry.path:*CurrentVersion\\\\Run\\\\* and registry.data.strings:*\\\\Users\\\\Public\\\\*)\nor (event.code:\"1\" and process.parent.name:(\"EXCEL.EXE\" or \"WINWORD.EXE\" or \"POWERPNT.EXE\") and process.name:(\"powershell.exe\" or \"cmd.exe\" or \"mshta.exe\" or \"wscript.exe\"))\nor (event.code:\"1\" and process.name:*.scr)\nor (event.code:\"3\" and destination.ip:(\"164.68.102.44\" or \"204.44.124.134\"))\nor (event.code:\"22\" and dns.question.name:(\"revivelife.in\" or \"vmi1701584.contaboserver.net\"))",
  "expect": [
   "WS-GOV-01",
   "WS-GOV-02"
  ],
  "dsl": {
   "bool": {
    "should": [
     {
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
        },
        {
         "query_string": {
          "fields": [
           "process.command_line"
          ],
          "query": "*http*"
         }
        }
       ]
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "11"
         }
        }
       ],
       "should": [
        {
         "query_string": {
          "fields": [
           "file.path"
          ],
          "query": "*.pdf.lnk"
         }
        },
        {
         "query_string": {
          "fields": [
           "file.path"
          ],
          "query": "*.xlam"
         }
        },
        {
         "query_string": {
          "fields": [
           "file.path"
          ],
          "query": "*\\\\Users\\\\Public\\\\*"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "query_string": {
          "fields": [
           "process.executable"
          ],
          "query": "*\\\\Users\\\\Public\\\\*"
         }
        }
       ]
      }
     },
     {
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
        },
        {
         "query_string": {
          "fields": [
           "registry.data.strings"
          ],
          "query": "*\\\\Users\\\\Public\\\\*"
         }
        }
       ]
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "bool": {
          "should": [
           {
            "match": {
             "process.name": "cmd.exe"
            }
           },
           {
            "match": {
             "process.name": "mshta.exe"
            }
           },
           {
            "match": {
             "process.name": "powershell.exe"
            }
           },
           {
            "match": {
             "process.name": "wscript.exe"
            }
           }
          ],
          "minimum_should_match": 1
         }
        }
       ],
       "should": [
        {
         "match": {
          "process.parent.name": "EXCEL.EXE"
         }
        },
        {
         "match": {
          "process.parent.name": "POWERPNT.EXE"
         }
        },
        {
         "match": {
          "process.parent.name": "WINWORD.EXE"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "query_string": {
          "fields": [
           "process.name"
          ],
          "query": "*.scr"
         }
        }
       ]
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "3"
         }
        }
       ],
       "should": [
        {
         "match": {
          "destination.ip": "164.68.102.44"
         }
        },
        {
         "match": {
          "destination.ip": "204.44.124.134"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "22"
         }
        }
       ],
       "should": [
        {
         "match": {
          "dns.question.name": "revivelife.in"
         }
        },
        {
         "match": {
          "dns.question.name": "vmi1701584.contaboserver.net"
         }
        }
       ],
       "minimum_should_match": 1
      }
     }
    ],
    "minimum_should_match": 1
   }
  },
  "threshold": {
   "field": [
    "host.name"
   ],
   "value": 1,
   "cardinality": [
    {
     "field": "event.code",
     "value": 3
    }
   ]
  }
 },
 {
  "id": "bsideslab-ax-corr-kql",
  "name": "BsidesLab - ARTEX / BLOODALCHEMY multi-stage activity on one host",
  "type": "threshold",
  "query": "(event.code:\"1\" and process.parent.name:(\"w3wp.exe\" or \"php-cgi.exe\" or \"httpd.exe\" or \"nginx.exe\" or \"mysqld.exe\") and process.name:(\"cmd.exe\" or \"powershell.exe\" or \"net.exe\" or \"net1.exe\" or \"curl.exe\" or \"whoami.exe\") and not process.command_line:*magick*)\nor (event.code:\"11\" and file.path:*zzartx*)\nor event.code:\"4720\"\nor (event.code:\"1\" and process.name:\"svchost.exe\" and not process.executable:(*\\\\System32\\\\* or *\\\\SysWOW64\\\\*))\nor (event.code:\"7\" and dll.code_signature.exists:false)\nor (event.code:\"1\" and process.name:\"curl.exe\" and process.parent.name:(\"wsmprovhost.exe\" or \"w3wp.exe\" or \"cmd.exe\"))\nor (event.code:\"3\" and destination.ip:(\"45.153.126.223\" or \"89.46.234.50\" or \"192.121.47.20\" or \"38.244.50.120\"))\nor (event.code:\"22\" and dns.question.name:(\"nginxmysql.com\" or \"sqlserver-sqlite.com\" or \"www.ddduuuppp.com\"))",
  "expect": [
   "SRV-SQL-01",
   "SRV-WEB-01"
  ],
  "dsl": {
   "bool": {
    "should": [
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "bool": {
          "should": [
           {
            "match": {
             "process.name": "cmd.exe"
            }
           },
           {
            "match": {
             "process.name": "curl.exe"
            }
           },
           {
            "match": {
             "process.name": "net.exe"
            }
           },
           {
            "match": {
             "process.name": "net1.exe"
            }
           },
           {
            "match": {
             "process.name": "powershell.exe"
            }
           },
           {
            "match": {
             "process.name": "whoami.exe"
            }
           }
          ],
          "minimum_should_match": 1
         }
        }
       ],
       "should": [
        {
         "match": {
          "process.parent.name": "httpd.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "mysqld.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "nginx.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "php-cgi.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "w3wp.exe"
         }
        }
       ],
       "must_not": [
        {
         "query_string": {
          "fields": [
           "process.command_line"
          ],
          "query": "*magick*"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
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
     },
     {
      "match": {
       "event.code": "4720"
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "match": {
          "process.name": "svchost.exe"
         }
        }
       ],
       "must_not": [
        {
         "bool": {
          "should": [
           {
            "query_string": {
             "fields": [
              "process.executable"
             ],
             "query": "*\\\\SysWOW64\\\\*"
            }
           },
           {
            "query_string": {
             "fields": [
              "process.executable"
             ],
             "query": "*\\\\System32\\\\*"
            }
           }
          ],
          "minimum_should_match": 1
         }
        }
       ]
      }
     },
     {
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
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "1"
         }
        },
        {
         "match": {
          "process.name": "curl.exe"
         }
        }
       ],
       "should": [
        {
         "match": {
          "process.parent.name": "cmd.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "w3wp.exe"
         }
        },
        {
         "match": {
          "process.parent.name": "wsmprovhost.exe"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "3"
         }
        }
       ],
       "should": [
        {
         "match": {
          "destination.ip": "192.121.47.20"
         }
        },
        {
         "match": {
          "destination.ip": "38.244.50.120"
         }
        },
        {
         "match": {
          "destination.ip": "45.153.126.223"
         }
        },
        {
         "match": {
          "destination.ip": "89.46.234.50"
         }
        }
       ],
       "minimum_should_match": 1
      }
     },
     {
      "bool": {
       "filter": [
        {
         "match": {
          "event.code": "22"
         }
        }
       ],
       "should": [
        {
         "match": {
          "dns.question.name": "nginxmysql.com"
         }
        },
        {
         "match": {
          "dns.question.name": "sqlserver-sqlite.com"
         }
        },
        {
         "match": {
          "dns.question.name": "www.ddduuuppp.com"
         }
        }
       ],
       "minimum_should_match": 1
      }
     }
    ],
    "minimum_should_match": 1
   }
  },
  "threshold": {
   "field": [
    "host.name"
   ],
   "value": 1,
   "cardinality": [
    {
     "field": "event.code",
     "value": 3
    }
   ]
  }
 },
 {
  "id": "bsideslab-ax-web-kql",
  "name": "BsidesLab - ARTEX agentic web attack from one source",
  "type": "threshold",
  "query": "event.dataset:\"iis.access\" and not source.ip:\"10.10.60.85\" and (\n  url.path:(\"/zzz-nonexistent-xyz123\" or \"/.git/config\" or \"/.env\" or \"/api/v1/debug\" or *zzartx*)\n  or user_agent.original:(*artex* or *spa-api-recon* or norma* or *scopeweaver*)\n)",
  "expect": [
   "205.214.59.31",
   "38.244.50.120"
  ],
  "dsl": {
   "bool": {
    "filter": [
     {
      "match": {
       "event.dataset": "iis.access"
      }
     }
    ],
    "must_not": [
     {
      "match": {
       "source.ip": "10.10.60.85"
      }
     }
    ],
    "should": [
     {
      "match": {
       "url.path": "/.env"
      }
     },
     {
      "match": {
       "url.path": "/.git/config"
      }
     },
     {
      "match": {
       "url.path": "/api/v1/debug"
      }
     },
     {
      "match": {
       "url.path": "/zzz-nonexistent-xyz123"
      }
     },
     {
      "query_string": {
       "fields": [
        "url.path"
       ],
       "query": "*zzartx*"
      }
     },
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
       "query": "*scopeweaver*"
      }
     },
     {
      "query_string": {
       "fields": [
        "user_agent.original"
       ],
       "query": "*spa\\-api\\-recon*"
      }
     },
     {
      "query_string": {
       "fields": [
        "user_agent.original"
       ],
       "query": "norma*"
      }
     }
    ],
    "minimum_should_match": 1
   }
  },
  "threshold": {
   "field": [
    "source.ip"
   ],
   "value": 20
  }
 },
 {
  "id": "bsideslab-cf-chain-eql",
  "name": "BsidesLab - ClickFix: Win+R paste -> hidden PowerShell -> internet",
  "type": "eql",
  "query": "sequence by host.name with maxspan=2m\n  [registry where event.code == \"13\" and registry.path : \"*\\\\RunMRU\\\\*\" and registry.data.strings : (\"*powershell*\",\"*mshta*\",\"*http*\")]\n  [process where event.code == \"1\" and process.parent.name == \"explorer.exe\" and process.name : (\"powershell.exe\",\"pwsh.exe\",\"mshta.exe\")]\n  [network where event.code == \"3\" and process.name : (\"powershell.exe\",\"pwsh.exe\",\"mshta.exe\") and\n     not cidrmatch(destination.ip, \"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\", \"127.0.0.0/8\")]",
  "expect": [
   "WS-FIN-07"
  ]
 },
 {
  "id": "bsideslab-sc-chain-eql",
  "name": "BsidesLab - SideCopy: drop in Users\\Public -> RAT -> AllaKore C2",
  "type": "eql",
  "query": "sequence by host.name with maxspan=10m\n  [file where file.path : \"C:\\\\Users\\\\Public\\\\*\"]\n  [process where process.name in (\"issas.exe\",\"quick.exe\")]\n  [network where destination.ip == \"164.68.102.44\"]",
  "expect": [
   "WS-GOV-01"
  ]
 },
 {
  "id": "bsideslab-apt36-chain-eql",
  "name": "BsidesLab - APT36: .xlam -> Office spawns script host -> .scr runs",
  "type": "eql",
  "query": "sequence by host.name with maxspan=30m\n  [file where event.code == \"11\" and file.path : \"*.xlam*\"]\n  [process where event.code == \"1\" and process.parent.name : (\"EXCEL.EXE\",\"WINWORD.EXE\") and process.name : (\"powershell.exe\",\"cmd.exe\",\"mshta.exe\",\"wscript.exe\")]\n  [process where event.code == \"1\" and process.name : \"*.scr\"]",
  "expect": [
   "WS-GOV-02"
  ]
 },
 {
  "id": "bsideslab-ax-webshell-chain-eql",
  "name": "BsidesLab - ARTEX: web shell written -> web server runs a shell -> account created",
  "type": "eql",
  "query": "sequence by host.name with maxspan=2h\n  [file where event.code == \"11\" and file.path : \"*zzartx*\"]\n  [process where event.code == \"1\" and process.parent.name : (\"w3wp.exe\",\"php-cgi.exe\") and process.name : (\"cmd.exe\",\"net.exe\",\"curl.exe\",\"powershell.exe\") and not process.command_line : \"*magick*\"]\n  [iam where event.code == \"4720\"]",
  "expect": [
   "SRV-WEB-01"
  ]
 },
 {
  "id": "bsideslab-ba-sideload-chain-eql",
  "name": "BsidesLab - BLOODALCHEMY: WinRM curl -> fake svchost -> unsigned DLL",
  "type": "eql",
  "query": "sequence by host.name with maxspan=15m\n  [process where event.code == \"1\" and process.parent.name == \"wsmprovhost.exe\" and process.name == \"curl.exe\"]\n  [process where event.code == \"1\" and process.name == \"svchost.exe\" and not process.executable : \"C:\\\\Windows\\\\System32\\\\*\"]\n  [library where dll.code_signature.exists == false]",
  "expect": [
   "SRV-SQL-01"
  ]
 }
]""")

def env_pw():
    try:
        for line in open(".env", encoding="utf-8"):
            if line.startswith("ELASTIC_PASSWORD="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:9200")
    ap.add_argument("--user", default="elastic")
    ap.add_argument("--password", default=os.environ.get("ELASTIC_PASSWORD") or env_pw())
    a = ap.parse_args()
    if not a.password:
        sys.exit("No password: pass --password or run from the hunting lab folder where .env lives.")
    tok = base64.b64encode(f"{a.user}:{a.password}".encode()).decode()
    hdr = {"Content-Type": "application/json", "Authorization": "Basic " + tok}
    def post(path, body):
        req = urllib.request.Request(a.url.rstrip("/") + path, data=json.dumps(body).encode(), headers=hdr, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code}: {e.read().decode()[:300]}")
    fails = 0
    for it in ITEMS:
        try:
            if it["type"] == "threshold":
                th = it["threshold"]; key = th["field"][0]
                agg = {"g": {"terms": {"field": key, "size": 1000, "min_doc_count": th["value"]}}}
                for c in th.get("cardinality") or []:
                    agg["g"]["aggs"] = {"c": {"cardinality": {"field": c["field"]}}}
                res = post("/bsideslab/_search", {"size": 0, "query": it["dsl"], "aggs": agg})
                got = set()
                for b in res["aggregations"]["g"]["buckets"]:
                    card = th.get("cardinality") or []
                    if not card or b["c"]["value"] >= card[0]["value"]:
                        got.add(b["key"])
            else:
                res = post("/bsideslab/_eql/search", {"query": it["query"], "size": 100})
                got = set()
                for s in res["hits"].get("sequences", []):
                    src = s["events"][0]["_source"]
                    got.add((src.get("host") or {}).get("name"))
        except Exception as e:
            fails += 1; print(f"XX   {it['id']:34s} ERROR {e}"); continue
        ok = got == set(it["expect"])
        fails += not ok
        print(f"{'ok' if ok else 'XX':4s} {it['id']:34s} alerts on {sorted(got)}" + ("" if ok else f"   expected {it['expect']}"))
    print(f"\nRESULT: {len(ITEMS)-fails} passed, {fails} failed")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
