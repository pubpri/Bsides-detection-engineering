/*
 * BsidesLab - inert BLOODALCHEMY loader simulator.
 *
 * Harmless teaching stand-in. It does exactly three visible things so the
 * detection layers have something real to see:
 *   1. loads graphics-hook-filter64.dll from its own folder  -> Sysmon EID 7
 *   2. opens a TCP connection to the lab C2 sink             -> Sysmon EID 3 / socket
 *   3. sleeps, then exits.
 * It contains no payload, no persistence, no evasion. Built as svchost.exe and
 * dropped in C:\ProgramData\Microsoft\DeviceSync to model the masquerade.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "ws2_32.lib")

#define C2_HOST "nginxmysql.com"   /* resolves to the lab sink */
#define C2_PORT "8080"

int main(void) {
    /* 1. side-load the DLL from the current directory (image-load event) */
    HMODULE h = LoadLibraryA("graphics-hook-filter64.dll");
    (void)h;

    /* 2. one inert CONNECT to the sink so a C2 socket exists */
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) == 0) {
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(C2_HOST, C2_PORT, &hints, &res) == 0 && res) {
            SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
            if (s != INVALID_SOCKET) {
                connect(s, res->ai_addr, (int)res->ai_addrlen);
                const char *beacon = "BSidesLab inert beacon\n";
                send(s, beacon, (int)strlen(beacon), 0);
                closesocket(s);
            }
            freeaddrinfo(res);
        }
        WSACleanup();
    }

    /* 3. stay resident briefly so osquery/YARA can observe the process */
    Sleep(1000 * 60 * 30);
    return 0;
}
