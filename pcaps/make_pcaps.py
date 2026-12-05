#!/usr/bin/env python3
"""Generate replay pcaps for the BsidesLab detection-engineering lab.

One pcap per scenario carrying the real IOCs, plus a benign baseline that must
raise zero alerts. Each HTTP/TLS flow includes a full TCP handshake so
Suricata's stream engine reassembles it and the app-layer parsers run.

Nothing here is a payload: HTTP bodies are absent or inert; TLS is a bare
ClientHello (no data). These pcaps exist only to make signatures fire.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scapy.all import IP, TCP, UDP, Ether, DNS, DNSQR, wrpcap, Raw
from scapy.all import load_layer
load_layer("tls")
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.extensions import TLS_Ext_ServerName, ServerName
from scapy.layers.tls.record import TLS
from iocs import CLICKFIX, SIDECOPY, ARTEX

T = [1000.0]          # monotonically increasing capture clock
def tick(dt=0.01):
    T[0] += dt
    return T[0]

def _stamp(pkts):
    out = []
    for p in pkts:
        p.time = tick()
        out.append(p)
    return out

def tcp_handshake(src, sport, dst, dport, seq=1000, ack_seq=5000):
    syn    = IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="S", seq=seq)
    synack = IP(src=dst, dst=src)/TCP(sport=dport, dport=sport, flags="SA", seq=ack_seq, ack=seq+1)
    ack    = IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="A", seq=seq+1, ack=ack_seq+1)
    return [syn, synack, ack], seq+1, ack_seq+1

def http_session(src, dst, dport, host, method, uri, ua, extra_headers=None, sport=44000):
    """A complete client HTTP request over an established TCP flow."""
    pk, cseq, sseq = tcp_handshake(src, sport, dst, dport)
    lines = [f"{method} {uri} HTTP/1.1", f"Host: {host}", f"User-Agent: {ua}",
             "Accept: */*"]
    if extra_headers:
        lines += extra_headers
    req = ("\r\n".join(lines) + "\r\n\r\n").encode()
    push = IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="PA",
                                    seq=cseq, ack=sseq)/Raw(load=req)
    ack  = IP(src=dst, dst=src)/TCP(sport=dport, dport=sport, flags="A",
                                    seq=sseq, ack=cseq+len(req))
    return pk + [push, ack]

def tls_session(src, dst, sni, sport=45000):
    pk, cseq, sseq = tcp_handshake(src, sport, dst, 443)
    ch = TLS(msg=[TLSClientHello(ext=[TLS_Ext_ServerName(
                servernames=[ServerName(servername=sni.encode())])])])
    raw = bytes(ch)
    push = IP(src=src, dst=dst)/TCP(sport=sport, dport=443, flags="PA",
                                    seq=cseq, ack=sseq)/Raw(load=raw)
    ack  = IP(src=dst, dst=src)/TCP(sport=443, dport=sport, flags="A",
                                    seq=sseq, ack=cseq+len(raw))
    return pk + [push, ack]

def dns_query(src, qname, server="10.10.0.53"):
    return [IP(src=src, dst=server)/UDP(sport=51000, dport=53)/
            DNS(rd=1, qd=DNSQR(qname=qname))]

def tcp_syn(src, dst, dport, sport=46000):
    return [IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="S", seq=42)]

# ---------------------------------------------------------------------------
WEB = ARTEX["web"]["ip"]              # 172.16.10.25 (HTTP_SERVERS)
VICTIM = "10.10.30.21"                # a HOME_NET workstation
OPS = ARTEX["ops_host"]               # external attacker
UA_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

def clickfix_pcap():
    p = []
    c2 = CLICKFIX["c2"][0]
    ua = CLICKFIX["ua_ps"]
    # 9000001 PowerShell UA fetching .ps1
    p += http_session(VICTIM, CLICKFIX["c2"][1], 80, c2, "GET", "/s.ps1", ua, sport=44001)
    # 9000002 PowerShell UA fetching .bin
    p += http_session(VICTIM, CLICKFIX["c2"][1], 80, c2, "GET", "/b/syncsvc.bin", ua, sport=44002)
    # 9000003 beacon GET /cdn/pixel.gif?id=
    p += http_session(VICTIM, CLICKFIX["c2"][1], 80, c2, "GET", "/cdn/pixel.gif?id=4821", ua, sport=44003)
    return _stamp(p)

def sidecopy_pcap():
    p = []
    # 9000014 DNS lookup of AllaKore C2 host
    p += dns_query(VICTIM, SIDECOPY["allakore_host"])
    # 9000011 TLS SNI revivelife.in
    p += tls_session(VICTIM, SIDECOPY["domain_ip"], SIDECOPY["domain"], sport=45011)
    # 9000012 AllaKore C2 SYN
    p += tcp_syn(VICTIM, SIDECOPY["allakore_ip"], SIDECOPY["allakore_ports"][0], sport=46012)
    # 9000013 Crimson C2 SYN
    p += tcp_syn(VICTIM, SIDECOPY["crimson_ip"], SIDECOPY["crimson_ports"][0], sport=46013)
    return _stamp(p)

def artex_pcap():
    p = []
    # 9000101 canary
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET",
                      ARTEX["canary"], "artex-i21861-canary", sport=44101)
    # 9000102 X-ARTX-KEY header
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/api/v1/status",
                      UA_CHROME, extra_headers=["X-ARTX-KEY: 21861"], sport=44102)
    # 9000103 alg:none JWT in uri
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET",
                      "/api/v1/auth?t=eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.", UA_CHROME, sport=44103)
    # 9000104 forged OAuth state
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET",
                      "/oauth/callback?code=x&state=notvalidb64!!", UA_CHROME, sport=44104)
    # 9000105 artex UA
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/", "artex-readonly/1.0", sport=44105)
    # 9000106 spa-api-recon UA
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/app", "Mozilla/5.0 (spa-api-recon)", sport=44106)
    # 9000107 scopeweaver UA
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/sitemap", "scopeweaver/2.1", sport=44107)
    # 9000108 norma/0.4 UA
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/home", "norma/0.4", sport=44108)
    # 9000109 web shell zzartx<n>.php
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "POST", "/uploads/zzartx0000.php", UA_CHROME, sport=44109)
    # 9000110 SSRF oast.me
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET",
                      "/api/v1/redirect?url=https://artex-21861.oast.me/", UA_CHROME, sport=44110)
    # 9000111 TLS webhook.site (exfil) - HOME -> EXTERNAL
    p += tls_session(WEB, "45.33.2.79", "webhook.site", sport=45111)
    # 9000112 WinRM pivot: web tier -> internal host on 5985
    p += tcp_syn(WEB, "10.10.10.40", 5985, sport=46112)
    # 9000113 DNS BLOODALCHEMY C2
    p += dns_query(WEB, ARTEX["ba_c2"][0][0])
    # 9000114 TLS BLOODALCHEMY C2
    p += tls_session(WEB, ARTEX["ba_c2"][1][1], ARTEX["ba_c2"][1][0], sport=45114)
    # 9000115 curl from bare IP downloading dll
    p += http_session(WEB, ARTEX["ba_c2"][0][1], 80, ARTEX["ba_c2"][0][1], "GET",
                      "/graphics-hook-filter64.dll", "curl/8.4.0", sport=44115)
    # 9000203 sensitive file probe .git/config
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/.git/config", "Mozilla/5.0 (spa-api-recon)", sport=44203)
    # 9000201 INFO js source map (used in the tuning exercise)
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/static/app.js.map", UA_CHROME, sport=44201)
    # 9000202 INFO swagger/openapi spec
    p += http_session(OPS, WEB, 80, "portal.contoso-lab.example", "GET", "/swagger/v1?format=openapi", UA_CHROME, sport=44202)
    return _stamp(p)

def baseline_pcap():
    """Benign traffic that must raise ZERO alerts."""
    p = []
    p += http_session(VICTIM, "198.51.100.40", 80, "news-portal.example", "GET",
                      "/markets/2026/rate-outlook.html", UA_CHROME, sport=44900)
    p += http_session(VICTIM, WEB, 80, "portal.contoso-lab.example", "GET",
                      "/api/v1/health", UA_CHROME, sport=44901)
    p += tls_session(VICTIM, "142.250.0.1", "teams.microsoft.com", sport=45900)
    p += dns_query(VICTIM, "graph.microsoft.com")
    return _stamp(p)

if __name__ == "__main__":
    out = os.path.dirname(os.path.abspath(__file__))
    for name, fn in (("clickfix", clickfix_pcap), ("sidecopy", sidecopy_pcap),
                     ("artex", artex_pcap), ("baseline", baseline_pcap)):
        pkts = [Ether()/p for p in fn()]
        path = os.path.join(out, f"{name}.pcap")
        wrpcap(path, pkts)
        print(f"wrote {name}.pcap  ({len(pkts)} packets)")
