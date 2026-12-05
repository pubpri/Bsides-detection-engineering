/*
   BSidesLab - SideCopy / APT36 detection rules
   Layer: FILE (HTA stagers, LNK, XLAM maldoc) and HASH (published samples)
*/
import "hash"

rule SideCopy_HTA_Stager
{
    meta:
        description = "SideCopy HTA stager calling back to the delivery domain"
        scenario    = "SideCopy"
        layer       = "file"
        mitre       = "T1218.005"   // Mshta
    strings:
        $hta   = "HTA:APPLICATION" nocase
        $vbs   = "VBScript" nocase
        $dom   = "revivelife.in" nocase
        $c2    = "contaboserver.net" nocase   // AllaKore C2 named in stage-2 HTAs
        $mshta = "mshta" nocase
    condition:
        $hta and (any of ($dom, $c2) or ($vbs and $mshta))
}

rule SideCopy_LNK_Mshta
{
    meta:
        description = "Windows shortcut (LNK) that launches mshta against a remote HTA"
        scenario    = "SideCopy"
        layer       = "file"
        mitre       = "T1204.002"
    strings:
        $mshta = "mshta" wide ascii nocase
        $hta   = ".hta" wide ascii nocase
        $dom   = "revivelife.in" wide ascii nocase
    condition:
        // LNK magic header 0x0000004C at offset 0
        uint32(0) == 0x0000004C and $mshta and ($hta or $dom)
}

rule APT36_XLAM_AddIn_Macro
{
    meta:
        description = "APT36 Excel add-in (.xlam) carrying an AutoOpen VBA project"
        scenario    = "APT36"
        layer       = "file"
        mitre       = "T1059.005"
    strings:
        $zip   = { 50 4B 03 04 }          // PK zip header (OOXML container)
        $vba   = "vbaProject.bin" nocase
        $addin = "macroEnabled.main" nocase
        $auto  = "Auto_Open" nocase
    condition:
        $zip at 0 and $vba and ($addin or $auto)
}

rule SideCopy_Known_Samples_Apr2024
{
    meta:
        description = "Published SideCopy/APT36 file hashes (Seqrite, Apr 2024)"
        scenario    = "SideCopy/APT36"
        layer       = "hash"
        note        = "teach the hash module; on-disk demo uses a goodware hash, live hits come from Elastic"
    condition:
        hash.md5(0, filesize) == "6cdc79655e9866e31f6c901d0a05401d" or  // jfhdsjfh.hta
        hash.md5(0, filesize) == "1e5285ee087c0d73c76fd5b0b7bc787c" or  // hta.dll
        hash.md5(0, filesize) == "dbf196ccb2fe4b6fb01f93a603056e55" or  // flutter.hta
        hash.md5(0, filesize) == "37b10e4ac08534ec36a59be0009a63b4" or  // plugins.hta
        hash.md5(0, filesize) == "afb24ec01881b91c220fec8bb2f53291"     // dgms.xlam
}
