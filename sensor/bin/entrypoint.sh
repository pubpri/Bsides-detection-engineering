#!/usr/bin/env bash
# Sensor entrypoint: a password-protected browser terminal the instructor drives.
# Suricata/YARA are launched on demand with the helpers so the room sees the command.
set -e
mkdir -p /var/log/suricata/files /pcaps
cat > /etc/motd <<'M'
BsidesLab sensor. Helpers:
  run-replay <clickfix|sidecopy|artex|baseline|all>   replay a pcap through Suricata
  run-suricata-live                                   live capture (sensor-live only)
  eve-alerts                                          list alerts from eve.json
  run-yara <path>                                     scan with the lab YARA rules
  bash /kit/tools/selftest_tools.sh                   full YARA/Suricata/osquery check
M
echo 'cat /etc/motd' >> /root/.bashrc
AUTH=()
[ -n "${TTYD_CRED:-}" ] && AUTH=(-c "$TTYD_CRED")
exec ttyd -p "${TTYD_PORT:-7681}" -W "${AUTH[@]}" bash
