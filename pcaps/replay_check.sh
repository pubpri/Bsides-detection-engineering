#!/usr/bin/env bash
# Replay each pcap through Suricata and report the SIDs that fired.
set -u
RULES="$(dirname "$0")/../suricata/rules/bsideslab.rules"
YAML="$(dirname "$0")/suricata-test.yaml"
cat > "$YAML" <<'EOF'
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[10.10.0.0/16,172.16.10.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "172.16.10.25"
  port-groups:
    HTTP_PORTS: "[80,8080]"
default-rule-path: /tmp
rule-files: []
app-layer:
  protocols:
    tls: {enabled: yes, detection-ports: {dp: 443}}
    http: {enabled: yes}
    dns: {enabled: yes}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types: [{alert: {}}]
EOF
for pc in clickfix sidecopy artex baseline; do
  d="/tmp/suri_$pc"; rm -rf "$d"; mkdir -p "$d"
  suricata -S "$RULES" -c "$YAML" -r "$(dirname "$0")/$pc.pcap" -l "$d" >/dev/null 2>&1
  sids=$(python3 -c "
import json,sys
s=sorted({json.loads(l)['alert']['signature_id'] for l in open('$d/eve.json') if '\"alert\"' in l})
print(' '.join(str(x) for x in s) if s else '(none)')
")
  echo "$pc: $sids"
done
