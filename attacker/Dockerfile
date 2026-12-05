# BsidesLab - attacker infrastructure stand-in (inert)
# Sinkholes every campaign domain to itself, serves harmless files on the real
# URL paths, and answers CONNECT/TCP so the victim's "C2" traffic stays in-lab.
FROM alpine:3.20

RUN apk add --no-cache dnsmasq python3 bash tcpdump

RUN apk add --no-cache openssl
COPY dnsmasq.hosts   /etc/dnsmasq.hosts
COPY sink.py         /opt/sink.py
COPY iocs.py         /opt/iocs.py
COPY replay          /opt/replay
COPY entrypoint.sh   /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 53 DNS, 80/443 web + C2, 8080 proxy CONNECT
EXPOSE 53/udp 80 443 8080
ENTRYPOINT ["/entrypoint.sh"]
