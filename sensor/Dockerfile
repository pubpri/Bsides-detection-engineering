# BsidesLab - network sensor: Suricata 7 + YARA, with a browser terminal (ttyd)
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
# Suricata 7 comes from bookworm-backports (bookworm itself ships 6.x);
# the lab rules were validated on 7.
RUN echo "deb http://deb.debian.org/debian bookworm-backports main" \
      > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends -t bookworm-backports suricata \
 && apt-get install -y --no-install-recommends \
      yara python3-yara tcpdump python3 jq ca-certificates procps iproute2 \
      curl less nano \
 && rm -rf /var/lib/apt/lists/* \
 && suricata -V

# ttyd browser terminal (static build)
RUN curl -fsSL https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.x86_64 \
      -o /usr/local/bin/ttyd && chmod +x /usr/local/bin/ttyd

COPY suricata.yaml       /etc/suricata/suricata.yaml
COPY rules               /etc/suricata/rules
COPY yara                /opt/yara
COPY bin                 /opt/bin
RUN chmod +x /opt/bin/*
ENV PATH=/opt/bin:$PATH

EXPOSE 7681
ENTRYPOINT ["/opt/bin/entrypoint.sh"]
