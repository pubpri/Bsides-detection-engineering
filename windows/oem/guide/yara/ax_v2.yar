rule LAB_ARTEX_WebShell
{
    meta:
        description = "ARTEX web-shell artefact by its published name and markers"
        mitre       = "T1505.003"
    strings:
        $name  = "zzartx" nocase
        $stage = "artx5v" nocase
        $acct  = "ArtexProbe" nocase
    condition:
        any of them
}

rule LAB_BLOODALCHEMY_Loader
{
    meta:
        description = "BLOODALCHEMY side-load DLL / config: leaked build path"
        mitre       = "T1574.002"
    strings:
        $proj = "\\ProjectX\\Merman_New\\" nocase
        $dll  = "graphics-hook-filter64" nocase
    condition:
        $proj or (uint16(0) == 0x5A4D and $dll)
}

rule LAB_BLOODALCHEMY_C2
{
    meta:
        description = "BLOODALCHEMY C2 domain inside a file or process"
    strings:
        $d1 = "nginxmysql.com" nocase
        $d2 = "sqlserver-sqlite.com" nocase
        $d3 = "ddduuuppp.com" nocase
    condition:
        any of them
}
