rule LAB_ClickFix_v1
{
    strings:
        $ps = "powershell" nocase
    condition:
        $ps
}
