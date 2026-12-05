/*
   BSidesLab - ARTEX -> BLOODALCHEMY detection rules
   Layers: FILE (web-shell artifact, loader config), HASH (published BA files),
           MEMORY (masqueraded svchost holding C2 domains)
*/
import "hash"

rule ARTEX_WebShell_Artifact
{
    meta:
        description = "ARTEX web-shell artifact by published name/marker"
        scenario    = "ARTEX"
        layer       = "file"
        mitre       = "T1505.003"
    strings:
        $name  = "zzartx" nocase
        $stage = "artx5v" nocase
        $acct  = "ArtexProbe" nocase
    condition:
        any of them
}

rule ARTEX_Agent_Traffic_Log
{
    meta:
        description = "ARTEX agentic user agents / canary probing in a saved web log or captured response"
        scenario    = "ARTEX"
        layer       = "file"
        note        = "for scanning IIS logs or Suricata-extracted content; network layer catches this live"
        mitre       = "T1595"
    strings:
        $norma  = "norma/0.4" nocase
        $spa    = "spa-api-recon" nocase
        $canary = "artex-i" nocase
        $ua     = /artex-(readonly|pentest|audit)/ nocase
        $cpath  = "zzz-nonexistent-xyz123" nocase
    condition:
        2 of them
}

rule HUNT_PHP_Request_To_Sink
{
    meta:
        description = "HUNT: PHP file passing request input straight into a dynamic sink"
        scenario    = "ARTEX / generic web shell"
        layer       = "file"
        note        = "broad hunt rule - expect goodware review; tune per environment"
        mitre       = "T1505.003"
    strings:
        $php  = "<?php"
        $req  = /\$_(REQUEST|GET|POST|COOKIE)\s*\[[^\]]+\]/
        $sink = /\b(eval|assert|system|shell_exec|passthru|popen|proc_open)\s*\(/
    condition:
        $php and $req and $sink
}

rule BLOODALCHEMY_Loader_Project_Path
{
    meta:
        description = "BLOODALCHEMY/VaporPanda loader build path and masquerade dir"
        scenario    = "ARTEX / BLOODALCHEMY"
        layer       = "file"
        mitre       = "T1574.002"   // DLL side-loading
    strings:
        $proj = "\\ProjectX\\Merman_New\\" nocase
        $dir  = "ProgramData\\Microsoft\\DeviceSync" nocase
        $dll  = "graphics-hook-filter64" nocase
    condition:
        $proj or ($dir and $dll)
}

rule BLOODALCHEMY_Known_Files_VaporPanda
{
    meta:
        description = "Published BLOODALCHEMY file hashes"
        scenario    = "ARTEX / BLOODALCHEMY"
        layer       = "hash"
    condition:
        hash.sha256(0, filesize) == "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068" or
        hash.sha256(0, filesize) == "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4" or
        hash.sha256(0, filesize) == "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab"
}

rule BLOODALCHEMY_Beacon_Memory
{
    meta:
        description = "BLOODALCHEMY C2 domains in a running process's memory"
        scenario    = "ARTEX / BLOODALCHEMY"
        layer       = "memory"
        note        = "scan the masqueraded svchost.exe outside System32"
    strings:
        $d1 = "nginxmysql.com" nocase
        $d2 = "sqlserver-sqlite.com" nocase
        $d3 = "ddduuuppp.com" nocase
    condition:
        any of them
}
