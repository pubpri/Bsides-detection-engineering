rule LAB_SideCopy_LNK
{
    meta:
        description = "Shortcut (.lnk) that runs mshta against a remote .hta"
    strings:
        $mshta = "mshta" wide ascii nocase
        $hta   = ".hta" wide ascii nocase
    condition:
        uint32(0) == 0x0000004C and $mshta and $hta
}

rule LAB_SideCopy_HTA
{
    meta:
        description = "HTA stager tied to SideCopy infrastructure"
    strings:
        $hta = "HTA:APPLICATION" nocase
        $d1  = "revivelife.in" nocase
        $d2  = "contaboserver.net" nocase
    condition:
        $hta and any of ($d*)
}

rule LAB_APT36_XLAM
{
    meta:
        description = "Excel add-in (.xlam) that carries a macro project"
    strings:
        $vba  = "vbaProject.bin" nocase
        $auto = "Auto_Open" nocase
    condition:
        uint32(0) == 0x04034B50 and $vba and $auto
}
