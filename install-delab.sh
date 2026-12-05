#!/usr/bin/env bash
# =============================================================================
#  BsidesLab Detection Engineering lab - all-in-one installer
#
#  Installs Docker + requirements, checks KVM, opens the firewall, builds the
#  lab and starts it listening on 0.0.0.0 so attendees can reach it over the
#  network. Safe to re-run: every step skips work that is already done.
#
#  Usage (as root, from the kit folder):
#     sudo ./install-delab.sh                  # everything, Windows VM if KVM exists
#     sudo ./install-delab.sh --no-windows     # sensor + attacker only (no KVM needed)
#     sudo ./install-delab.sh --bind 10.10.100.30 --password 'S3cret!'
#
#  Options:
#     --bind IP          address to publish ports on        (default 0.0.0.0)
#     --no-windows       skip the Windows VM
#     --password PASS    password for the sensor terminal and the Windows user
#     --sensor-port N    browser terminal port               (default 7681)
#     --viewer-port N    Windows browser desktop port        (default 8006)
#     --rdp-port N       Windows RDP port                    (default 3389)
#     --win-ram 4G       RAM for Windows                     (default 4G)
#     --no-firewall      don't touch ufw/firewalld
#     -y                 don't ask before continuing
# =============================================================================
set -Eeuo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
LOG=/var/log/bsides-delab-install.log
BIND_IP=0.0.0.0; WITH_WINDOWS=auto; PASSWORD='BSidesLab!2026'
SENSOR_PORT=7681; VIEWER_PORT=8006; RDP_PORT=3389; WIN_RAM=4G; FIREWALL=1; ASSUME_YES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --bind) BIND_IP="$2"; shift ;;
    --no-windows) WITH_WINDOWS=0 ;;
    --password) PASSWORD="$2"; shift ;;
    --sensor-port) SENSOR_PORT="$2"; shift ;;
    --viewer-port) VIEWER_PORT="$2"; shift ;;
    --rdp-port) RDP_PORT="$2"; shift ;;
    --win-ram) WIN_RAM="$2"; shift ;;
    --no-firewall) FIREWALL=0 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown option: $1"; exit 1 ;;
  esac; shift
done

# ---------------------------------------------------------------- helpers
C_G='\033[1;32m'; C_Y='\033[1;33m'; C_R='\033[1;31m'; C_B='\033[1;34m'; C_0='\033[0m'
step(){ echo -e "\n${C_B}==> $*${C_0}"; }
ok(){   echo -e "  ${C_G}OK${C_0}  $*"; }
warn(){ echo -e "  ${C_Y}!!${C_0}  $*"; }
die(){  echo -e "  ${C_R}XX${C_0}  $*"; exit 1; }
trap 'die "failed at line $LINENO - see $LOG"' ERR
[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0"
case "$PASSWORD" in *"'"*) die "the password must not contain a single quote" ;; esac
mkdir -p "$(dirname "$LOG")"; exec > >(tee -a "$LOG") 2>&1
echo "BsidesLab DE installer - $(date) - kit: $KIT"

[ -x "$KIT/delab" ] || [ -f "$KIT/delab" ] || die "run this from the unzipped kit folder (delab/ not found next to the script)"
chmod +x "$KIT/delab" "$KIT"/tools/*.sh "$KIT"/sensor/bin/* "$KIT"/attacker/entrypoint.sh 2>/dev/null || true

# ---------------------------------------------------------------- 1. OS packages
step "1/8  OS packages"
. /etc/os-release
PM=""
if command -v apt-get >/dev/null; then PM=apt
elif command -v dnf >/dev/null; then PM=dnf
elif command -v yum >/dev/null; then PM=yum
else die "unsupported OS ($PRETTY_NAME): need apt, dnf or yum"; fi
echo "  $PRETTY_NAME ($PM)"
if [ "$PM" = apt ]; then
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
  APT=(apt-get -y -o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
  # Ubuntu runs unattended-upgrades after boot and holds the apt lock - say so instead of looking frozen
  if pgrep -x unattended-upgr >/dev/null || pgrep -f '/usr/bin/unattended-upgrade' >/dev/null || fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; then
    warn "another apt/unattended-upgrades run holds the package lock - waiting for it (up to 15 min, do not interrupt)"
  fi
  echo "  apt-get update ..."
  "${APT[@]}" update 2>&1 | tail -3 | sed 's/^/    /'
  echo "  apt-get install curl jq python3 python3-scapy cpu-checker ..."
  "${APT[@]}" install curl ca-certificates unzip jq python3 python3-scapy iproute2 cpu-checker psmisc 2>&1 | grep -E '^(Setting up|E:)' | sed 's/^/    /' || true
  for b in curl jq python3; do command -v "$b" >/dev/null || die "$b did not install - see $LOG"; done
else
  $PM install -y curl ca-certificates unzip jq python3 iproute 2>&1 | tail -3 | sed 's/^/    /'
  python3 -m pip install -q scapy 2>/dev/null || warn "scapy not installed - the shipped pcaps will be used"
fi
ok "base packages"

# ---------------------------------------------------------------- 2. Docker
step "2/8  Docker Engine + Compose"
if ! command -v docker >/dev/null; then
  echo "  installing Docker from get.docker.com (2-5 min) ..."
  curl -fsSL https://get.docker.com | sh 2>&1 | grep -E '^(\+ |# )' | tail -15 | sed 's/^/    /'
  command -v docker >/dev/null || die "Docker install failed - see $LOG"
  ok "docker installed"
else ok "docker present ($(docker --version | cut -d, -f1))"; fi
systemctl enable --now docker >/dev/null 2>&1 || true
if ! docker compose version >/dev/null 2>&1; then
  if [ "$PM" = apt ]; then "${APT[@]}" install docker-compose-plugin 2>&1 | tail -2 | sed 's/^/    /' 
  else $PM install -y -q docker-compose-plugin >/dev/null; fi
fi
docker compose version >/dev/null 2>&1 || die "docker compose plugin missing"
docker info >/dev/null 2>&1 || die "docker daemon not running"
ok "$(docker compose version | head -1)"

# ---------------------------------------------------------------- 3. KVM
step "3/8  KVM (needed only for the Windows VM)"
VIRT_FLAGS=$(grep -Ec '(vmx|svm)' /proc/cpuinfo || true)
if [ "$VIRT_FLAGS" -gt 0 ]; then
  modprobe kvm 2>/dev/null || true
  grep -q vmx /proc/cpuinfo && modprobe kvm_intel 2>/dev/null || true
  grep -q svm /proc/cpuinfo && modprobe kvm_amd   2>/dev/null || true
fi
if [ -e /dev/kvm ]; then
  ok "/dev/kvm present ($VIRT_FLAGS vCPUs with VT)"
  [ "$WITH_WINDOWS" = auto ] && WITH_WINDOWS=1
else
  warn "no /dev/kvm (CPU virtualisation flags: $VIRT_FLAGS)"
  if [ "$(systemd-detect-virt 2>/dev/null || echo none)" != none ]; then
    warn "this machine is a VM ($(systemd-detect-virt)). On a Proxmox host:"
    echo  "        echo 'options kvm-intel nested=Y' > /etc/modprobe.d/kvm-intel.conf   # kvm-amd on AMD"
    echo  "        qm set <VMID> --cpu host && qm stop <VMID> && qm start <VMID>"
  fi
  [ "$WITH_WINDOWS" = 1 ] && die "Windows requested but KVM is unavailable"
  WITH_WINDOWS=0
  warn "continuing WITHOUT the Windows VM (Suricata + YARA demos still work). Re-run this script after enabling KVM."
fi

# ---------------------------------------------------------------- 4. capacity + ports
step "4/8  Capacity and ports"
FREE_GB=$(df -BG --output=avail "$KIT" | tail -1 | tr -dc 0-9)
MEM_GB=$(awk '/MemAvailable/{printf "%d",$2/1048576}' /proc/meminfo)
echo "  free disk ${FREE_GB}G, available RAM ${MEM_GB}G"
if [ "$WITH_WINDOWS" = 1 ]; then
  [ "$FREE_GB" -ge 60 ] || warn "Windows needs ~60G free disk (have ${FREE_GB}G)"
  [ "$MEM_GB" -ge 6 ]   || warn "Windows needs ~6G free RAM (have ${MEM_GB}G)"
fi
PORTS=("$SENSOR_PORT"); [ "$WITH_WINDOWS" = 1 ] && PORTS+=("$VIEWER_PORT" "$RDP_PORT")
for p in "${PORTS[@]}"; do
  if ss -ltnH "sport = :$p" | grep -q . && ! docker ps --format '{{.Names}}' | grep -q '^delab-'; then
    die "port $p is already in use - pick another with --sensor-port/--viewer-port/--rdp-port"
  fi
done
ok "ports free: ${PORTS[*]}"
docker network ls --format '{{.Name}}' | grep -q '^bsides-delab_delab$' || \
  ! ip route | grep -q '^172\.30\.0\.0/24' || die "172.30.0.0/24 is already routed on this host - edit the subnet in compose/docker-compose.yml"

if [ "$ASSUME_YES" -ne 1 ] && [ -t 0 ]; then
  echo; echo "  Bind ${BIND_IP} | Windows VM: $([ "$WITH_WINDOWS" = 1 ] && echo yes || echo no)"
  read -r -p "  Continue? [Y/n] " a; [[ "${a:-Y}" =~ ^[Yy] ]] || exit 0
fi

# ---------------------------------------------------------------- 5. config
step "5/8  Lab configuration (compose/.env)"
cat > "$KIT/compose/.env" <<EOF
# written by install-delab.sh - $(date)
BIND_IP=${BIND_IP}
WITH_WINDOWS=${WITH_WINDOWS}
SENSOR_PORT=${SENSOR_PORT}
VIEWER_PORT=${VIEWER_PORT}
RDP_PORT=${RDP_PORT}
WIN_RAM=${WIN_RAM}
WIN_CPUS=2
WIN_PASSWORD='${PASSWORD}'
TTYD_CRED='analyst:${PASSWORD}'
EOF
chmod 600 "$KIT/compose/.env"
ok "ports bound to ${BIND_IP}"

# ---------------------------------------------------------------- 6. firewall
step "6/8  Firewall"
if [ "$FIREWALL" = 1 ]; then
  if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    for p in "${PORTS[@]}"; do ufw allow "$p"/tcp >/dev/null; done
    [ "$WITH_WINDOWS" = 1 ] && ufw allow "$RDP_PORT"/udp >/dev/null
    ok "ufw: opened ${PORTS[*]}"
  elif systemctl is-active --quiet firewalld 2>/dev/null; then
    for p in "${PORTS[@]}"; do firewall-cmd -q --permanent --add-port="$p"/tcp; done
    [ "$WITH_WINDOWS" = 1 ] && firewall-cmd -q --permanent --add-port="$RDP_PORT"/udp
    firewall-cmd -q --reload; ok "firewalld: opened ${PORTS[*]}"
  else ok "no active host firewall"; fi
else warn "firewall left untouched (--no-firewall)"; fi

# ---------------------------------------------------------------- 7. build + start
step "7/8  Build and start"
cd "$KIT"
if [ "$WITH_WINDOWS" = 1 ]; then ./delab fetch; ok "Windows installers ready"; fi
./delab build
./delab up >/dev/null
ok "containers started"
for _ in $(seq 1 30); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${SENSOR_PORT}/" || true)
  [ "$code" = 401 ] || [ "$code" = 200 ] && break; sleep 2
done
[ "${code:-000}" = 401 ] || [ "${code:-000}" = 200 ] && ok "sensor terminal answering (HTTP $code)" || warn "sensor terminal not answering yet"

# ---------------------------------------------------------------- 8. self-test
step "8/8  Self-test (YARA + Suricata + osquery pack)"
if ./delab selftest | tee /tmp/delab-selftest.txt | grep -q "RESULT: .* 0 failed"; then
  ok "$(grep RESULT /tmp/delab-selftest.txt)"
else warn "self-test reported failures - see /tmp/delab-selftest.txt"; fi

# ---------------------------------------------------------------- done
IPS=$(hostname -I | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -vE '^172\.(1[7-9]|2[0-9]|3[01])\.' || true)
echo -e "\n${C_G}================  BsidesLab Detection Engineering lab is up  ================${C_0}"
for ip in $IPS; do
  echo "  Sensor terminal (Suricata/YARA) : http://$ip:${SENSOR_PORT}    login analyst / ${PASSWORD}"
  [ "$WITH_WINDOWS" = 1 ] && {
  echo "  Windows desktop (browser)       : http://$ip:${VIEWER_PORT}"
  echo "  Windows RDP                     : $ip:${RDP_PORT}             user  analyst / ${PASSWORD}"; }
done
if [ "$WITH_WINDOWS" = 1 ]; then cat <<EOF

  Windows is installing itself now (first boot ~20-40 min). Watch it on the desktop URL.
  When the desktop appears and you are logged in:
     1. wait ~2 min for staging, then in the VM run (admin PowerShell):
          powershell -ExecutionPolicy Bypass -File C:\\ProgramData\\bsideslab\\verify_vm.ps1
     2. back on this host:  ./delab golden      (snapshot; './delab reset' restores it in ~1 min)
EOF
fi
cat <<EOF

  Demo commands (run here, from $KIT):
     ./delab replay all     Suricata on the scenario pcaps
     ./delab artex          live ARTEX web replay at the VM's IIS
     ./delab selftest       re-check everything
     ./delab down           stop the lab
  Install log: $LOG
EOF
