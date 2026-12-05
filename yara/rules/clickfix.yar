/*
   BSidesLab - ClickFix detection rules
   Layer: FILE (lure page, dropped stage) and MEMORY (beaconing PowerShell)
   Built live in the workshop. Every string below is an inert marker.
*/

rule ClickFix_Lure_Page
{
    meta:
        author      = "BSidesLab"
        description = "HTML lure that tells the victim to paste a command into Win+R"
        scenario    = "ClickFix"
        layer       = "file"
        mitre       = "T1204.004"   // Malicious Copy and Paste
    strings:
        $run   = "Win + R" nocase
        $paste = "Ctrl + V" nocase
        $ps    = "powershell" nocase
        $iex1  = "| iex" nocase
        $iex2  = "Invoke-Expression" nocase
        $robot = "I am not a robot" nocase
    condition:
        // a page telling the user to paste, that also hides a powershell one-liner
        $run and $paste and $ps and (any of ($iex1, $iex2)) and $robot
}

rule ClickFix_PowerShell_Stage
{
    meta:
        description = "Downloaded ClickFix PowerShell stage / beacon stand-in"
        scenario    = "ClickFix"
        layer       = "file"
        mitre       = "T1059.001"
    strings:
        $c2   = "cdn-update-sync.example" nocase
        $bin  = "/b/syncsvc.bin" nocase
        $sp   = "Start-Sleep" nocase
        $eap  = "ErrorActionPreference" nocase
    condition:
        $c2 and ($bin or ($sp and $eap))
}

rule ClickFix_PowerShell_Memory
{
    meta:
        description = "ClickFix markers in the memory of a running PowerShell process"
        scenario    = "ClickFix"
        layer       = "memory"
        note        = "run against process memory via the osquery yara table or 'yara -p <pid>'"
    strings:
        $c2    = "cdn-update-sync.example" nocase
        $iwr   = "iwr http://" nocase
        $iex   = "| iex" nocase
        $robot = "Verification ID 4821" nocase
    condition:
        $c2 and $iwr and $iex and $robot
}
