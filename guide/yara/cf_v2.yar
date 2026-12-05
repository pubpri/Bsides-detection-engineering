rule LAB_ClickFix_Lure
{
    meta:
        description = "Page that tells the user to paste a PowerShell command into Win+R"
        mitre       = "T1204.004"
    strings:
        $run   = "Win + R" nocase
        $paste = "Ctrl + V" nocase
        $ps    = "powershell" nocase
        $iex   = "| iex" nocase
        $robot = "I am not a robot" nocase
    condition:
        $run and $paste and $ps and $iex and $robot
}

rule LAB_ClickFix_Stage
{
    meta:
        description = "PowerShell stage pulled from the ClickFix C2"
    strings:
        $c2  = "cdn-update-sync.example" nocase wide ascii
        $bin = "/b/syncsvc.bin" nocase wide ascii
    condition:
        $c2 and $bin
}
