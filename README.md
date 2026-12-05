# BsidesLab — Detection Engineering Lab (instructor kit)

A standalone lab for teaching detection engineering with **osquery, YARA, Suricata**
and **Elastic (KQL/ES|QL)** against three staged attacks: **ClickFix, SideCopy/APT36,
ARTEX → BLOODALCHEMY**. Separate Docker project (`bsides-delab`); it does not touch
the hunting lab (`bsideslab`).

## Quick start (on falco) - one command
    unzip BsidesLab_Detection_Engineering_Lab_Kit.zip && cd delab
    sudo ./install-delab.sh                 # Docker + requirements, KVM check, firewall, build, start on 0.0.0.0, self-test
    sudo ./install-delab.sh --no-windows    # without the Windows VM (no KVM needed)
    sudo ./install-delab.sh --help          # all options (--bind, --password, ports, -y)

It prints the URLs at the end (also: ./delab urls):
    sensor terminal  http://<host-ip>:7681   (login analyst / password)
    windows desktop  http://<host-ip>:8006   |  RDP <host-ip>:3389

After the first Windows boot finishes (~20-40 min): run verify_vm.ps1 in the VM,
then ./delab golden. ./delab reset restores that snapshot in ~1 min.

## Layout
    install-delab.sh   all-in-one installer (Docker, deps, KVM check, firewall, build, start)
    delab              CLI (fetch/build/up/down/reset/golden/replay/selftest)
    iocs.py            single source of truth for all IOCs
    compose/           docker-compose.yml (win-victim, lnx-sensor, lnx-attacker)
    attacker/          DNS sinkhole + inert web/C2 sink + ARTEX replay
    sensor/            Suricata 7 + YARA + browser terminal
    windows/           OEM install, Sysmon config, staging, compiled inert payloads, verify_vm.ps1
    osquery/           detection pack + schema validator
    yara/rules/        YARA rules (clickfix/sidecopy/artex)
    suricata/rules/    Suricata rules (26 SIDs)
    pcaps/             replay pcap generator (clickfix/sidecopy/artex/baseline)
    elastic/           validated KQL/EQL/ES|QL + validator (run against bsideslab)
    samples/           inert attack samples + goodware set
    guide/             every rule/query used in the step-by-step guide (osquery, yara, suricata)
    tools/             selftest_tools.sh

## Validated
    ./delab selftest                       # YARA, Suricata, osquery (tools)
    python3 elastic/validate_live.py       # run from the hunting lab folder: 20 Elastic queries vs the live bsideslab data

Everything here is inert: synthetic logs, harmless stand-ins, no working malware.
