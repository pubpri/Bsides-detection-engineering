/*
 * BsidesLab - inert side-load DLL stand-in (graphics-hook-filter64.dll).
 * Deliberately UNSIGNED so the authenticode / Sysmon "signed:false" detections
 * have something to catch. Does nothing on load. Carries the loader build-path
 * marker string so the YARA rule BLOODALCHEMY_Loader_Project_Path matches.
 */
#include <windows.h>

/* marker string the YARA rule keys on - inert data, never used */
__declspec(dllexport) const char *build_tag =
    "C:\\dev\\ProjectX\\Merman_New\\x64\\Release\\graphics-hook-filter64.pdb";

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID r) {
    (void)h; (void)reason; (void)r;
    return TRUE;
}
