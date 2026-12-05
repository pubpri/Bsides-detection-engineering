#!/usr/bin/env bash
# BsidesLab - deterministic self-test for the YARA and Suricata layers.
# Runs with local yara + suricata (works in the sandbox and on falco).
# Exit 0 = all PASS.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0; FAIL=0
ok(){ echo "  PASS $1"; PASS=$((PASS+1)); }
no(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }

echo "== YARA =="
python3 - "$ROOT" <<'PY'
import yara, os, glob, sys
root=sys.argv[1]
rules=yara.compile(filepaths={os.path.basename(f).split('.')[0]:f
    for f in glob.glob(os.path.join(root,"yara/rules/*.yar"))})
def hits(p): return {m.rule for m in rules.match(p)}
expect={
 "clickfix/verify.html":"ClickFix_Lure_Page","clickfix/s.ps1":"ClickFix_PowerShell_Stage",
 "sidecopy/jfhdsjfh.hta":"SideCopy_HTA_Stager","sidecopy/flutter.hta":"SideCopy_HTA_Stager",
 "sidecopy/Grant_of_Risk_and_HardShip_Allowances_Mar_24.pdf.lnk":"SideCopy_LNK_Mshta",
 "sidecopy/Imp message from dgms.xlam":"APT36_XLAM_AddIn_Macro",
 "artex/zzartx0000.php":"ARTEX_WebShell_Artifact",
 "artex/devicesync_config.bin":"BLOODALCHEMY_Loader_Project_Path",
 "artex/iis_recon.log":"ARTEX_Agent_Traffic_Log",
}
rc=0
for rel,rule in expect.items():
    p=os.path.join(root,"samples",rel)
    if rule in hits(p): print(f"  PASS yara {os.path.basename(rel)} -> {rule}")
    else: print(f"  FAIL yara {os.path.basename(rel)} -> expected {rule}, got {sorted(hits(p))}"); rc=1
gw=0
for p in glob.glob(os.path.join(root,"samples/goodware/*")):
    m=hits(p)
    if m: print(f"  FAIL goodware {os.path.basename(p)} matched {sorted(m)}"); gw+=1
print(f"  PASS goodware clean ({gw} hits)" if gw==0 else f"  FAIL goodware {gw} hits")
sys.exit(rc or (1 if gw else 0))
PY
[ $? -eq 0 ] && ok "yara layer" || no "yara layer"

echo "== Suricata =="
declare -A EXP=( [clickfix]="9000001 9000002 9000003"
  [sidecopy]="9000011 9000012 9000013 9000014"
  [artex]="9000101 9000102 9000103 9000104 9000105 9000106 9000107 9000108 9000109 9000110 9000111 9000112 9000113 9000114 9000115 9000201 9000202 9000203" )
YAML=/tmp/delab_suri.yaml
cat > "$YAML" <<'EOF'
%YAML 1.1
---
vars:
  address-groups: {HOME_NET: "[10.10.0.0/16,172.16.10.0/24]", EXTERNAL_NET: "!$HOME_NET", HTTP_SERVERS: "172.16.10.25"}
default-rule-path: /tmp
app-layer:
  protocols: {tls: {enabled: yes, detection-ports: {dp: 443}}, http: {enabled: yes}, dns: {enabled: yes}}
outputs: [{eve-log: {enabled: yes, filetype: regular, filename: eve.json, types: [{alert: {}}]}}]
EOF
for sc in clickfix sidecopy artex baseline; do
  d="/tmp/st_$sc"; rm -rf "$d"; mkdir -p "$d"
  suricata -S "$ROOT/suricata/rules/bsideslab.rules" -c "$YAML" -r "$ROOT/pcaps/$sc.pcap" -l "$d" >/dev/null 2>&1
  got=$(python3 -c "import json;print(' '.join(sorted({str(json.loads(l)['alert']['signature_id']) for l in open('$d/eve.json') if '\"alert\"' in l})))" 2>/dev/null)
  if [ "$sc" = baseline ]; then
    [ -z "$got" ] && ok "suricata baseline clean" || no "suricata baseline fired: $got"
  else
    miss=""; for s in ${EXP[$sc]}; do echo " $got " | grep -q " $s " || miss="$miss $s"; done
    [ -z "$miss" ] && ok "suricata $sc ($(echo $got|wc -w) SIDs)" || no "suricata $sc missing:$miss"
  fi
done

echo "== osquery pack =="
python3 "$ROOT/osquery/validate_pack.py" >/dev/null 2>&1 && ok "osquery pack schema" || no "osquery pack schema"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
