#!/bin/bash
# Start the DNS sinkhole and the web/C2 sink. All campaign domains resolve to
# this container's own IP so nothing leaves the lab network.
set -e

SELF_IP="$(hostname -i | awk '{print $1}')"
echo "[attacker] self IP: $SELF_IP"

# Rewrite the hosts file so every campaign domain points at this container.
awk -v ip="$SELF_IP" '{print ip" "$2}' /etc/dnsmasq.hosts > /etc/dnsmasq.hosts.live

# Campaign domains resolve to this container (addn-hosts); everything else is
# forwarded upstream so the guest behaves like a normal victim with internet.
dnsmasq \
  --no-daemon \
  --no-hosts \
  --server="${UPSTREAM_DNS:-1.1.1.1}" \
  --addn-hosts=/etc/dnsmasq.hosts.live \
  --listen-address="$SELF_IP" \
  --bind-interfaces \
  --log-queries \
  --log-facility=/var/log/dnsmasq.log &

echo "[attacker] dnsmasq up; starting sink"
exec python3 /opt/sink.py
