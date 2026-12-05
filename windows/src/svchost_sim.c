/*
 * BsidesLab - inert BLOODALCHEMY loader simulator.
 *
 * Harmless teaching stand-in. It does exactly three visible things so the
 * detection layers have something real to see:
 *   1. loads graphics-hook-filter64.dll from its own folder   -> Sysmon EID 7
 *   2. opens a proxy CONNECT session to the lab C2 sink and  -> Sysmon EID 3 /
 *      keeps it open for 5 minutes, then reconnects             open socket
 *   3. nothing else: no payload, no persistence, no evasion.
 * Built as svchost.exe and dropped in C:\ProgramData\Microsoft\DeviceSync.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <string.h>

#define C2_HOST "nginxmysql.com"   /* resolves to the lab sink */
#define C2_PORT "8080"

static void beacon_once(void) {
    struct addrinfo hints, *res = NULL;
    ZeroMemory(&hints, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(C2_HOST, C2_PORT, &hints, &res) != 0 || !res) { Sleep(60000); return; }
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s != INVALID_SOCKET && connect(s, res->ai_addr, (int)res->ai_addrlen) == 0) {
        const char *req = "CONNECT nginxmysql.com:443 HTTP/1.1\r\n"
                          "Host: nginxmysql.com:443\r\n\r\n";
        char buf[256];
        send(s, req, (int)strlen(req), 0);
        recv(s, buf, sizeof(buf), 0);
        Sleep(5 * 60 * 1000);          /* hold the session open */
    } else {
        Sleep(60000);
    }
    if (s != INVALID_SOCKET) closesocket(s);
    freeaddrinfo(res);
}

int main(void) {
    LoadLibraryA("graphics-hook-filter64.dll");   /* side-load (image-load event) */
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return 0;
    for (;;) beacon_once();
}
