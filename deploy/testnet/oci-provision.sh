#!/usr/bin/env bash
# Create the four Always Free testnet servers on Oracle Cloud, retrying while
# the region reports "Out of host capacity" for ARM (VM.Standard.A1.Flex).
# Runs on your own computer with a working `oci` CLI (~/.oci/config).
#
#   bash oci-provision.sh            # create network if needed, then retry until 4 servers run
#
# Creates ONLY free-tier resources: one VCN (10.0.0.0/16) with an internet
# gateway and a public subnet, an ingress rule for TCP 26600, and four
# VM.Standard.A1.Flex instances with 1 OCPU / 6 GB each (4 OCPU / 24 GB total =
# the Always Free allowance) and default boot volumes. It refuses to exceed 4
# A1 OCPUs in total. Output: name and public IP per server, also written to
# $PQN_DATA/oci-hosts.txt (outside the repository).
set -euo pipefail
export SUPPRESS_LABEL_WARNING=True PYTHONWARNINGS=ignore
NAMES=(pqn-v1 pqn-v2 pqn-v3 pqn-v4)
INTERVAL=${INTERVAL:-120}
SSH_PUB=${SSH_PUB:-$HOME/.ssh/id_ed25519.pub}
OUT=${PQN_DATA:-$HOME/.pureqoin-data}/oci-hosts.txt
T=$(grep '^tenancy=' ~/.oci/config | head -1 | cut -d= -f2)
[ -n "$T" ] || { echo "no tenancy in ~/.oci/config"; exit 1; }
[ -f "$SSH_PUB" ] || { echo "missing $SSH_PUB"; exit 1; }
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

# Retry any CLI call that fails with a transient auth/5xx error (new API keys
# take a few minutes to reach every service).
o() {
  local n=0 out err
  err=$(mktemp)
  while :; do
    if out=$(oci "$@" 2>"$err"); then rm -f "$err"; printf '%s' "$out"; return 0; fi
    n=$((n+1))
    if [ $n -ge 10 ] || ! grep -qE 'NotAuthenticated|"status": 5[0-9][0-9]|TooManyRequests|timed out' "$err"; then
      cat "$err" >&2; rm -f "$err"; return 1
    fi
    sleep 15
  done
}
# JSON query helper; the CLI prints nothing (not {}) for an empty list.
q() { python3 -c 'import json,sys; s=sys.stdin.read(); d=json.loads(s) if s.strip() else {}; exec(sys.argv[1])' "$1"; }

AD=$(o iam availability-domain list --compartment-id "$T" | q 'print(d["data"][0]["name"])')
IMG=$(o compute image list --compartment-id "$T" --operating-system "Canonical Ubuntu" --operating-system-version "24.04" \
      --shape VM.Standard.A1.Flex --sort-by TIMECREATED --sort-order DESC | q 'print(d["data"][0]["id"])')
log "AD $AD; image $(o compute image get --image-id "$IMG" | q 'print(d["data"]["display-name"])')"

# ---- network (idempotent) ----
VCN=$(o network vcn list --compartment-id "$T" --display-name pqn-vcn | q 'print(next((v["id"] for v in d.get("data",[]) if v["lifecycle-state"]=="AVAILABLE"),""))')
if [ -z "$VCN" ]; then
  log "creating VCN pqn-vcn"
  VCN=$(o network vcn create --compartment-id "$T" --display-name pqn-vcn --cidr-blocks '["10.0.0.0/16"]' --dns-label pqnvcn --wait-for-state AVAILABLE | q 'print(d["data"]["id"])')
fi
IGW=$(o network internet-gateway list --compartment-id "$T" --vcn-id "$VCN" | q 'print(next((g["id"] for g in d.get("data",[])),""))')
if [ -z "$IGW" ]; then
  log "creating internet gateway"
  IGW=$(o network internet-gateway create --compartment-id "$T" --vcn-id "$VCN" --is-enabled true --display-name pqn-igw --wait-for-state AVAILABLE | q 'print(d["data"]["id"])')
fi
RT=$(o network vcn get --vcn-id "$VCN" | q 'print(d["data"]["default-route-table-id"])')
if ! o network route-table get --rt-id "$RT" | q 'sys.exit(0 if any(r["destination"]=="0.0.0.0/0" for r in d["data"]["route-rules"]) else 1)'; then
  log "adding default route to the internet gateway"
  o network route-table update --rt-id "$RT" --force --route-rules "[{\"destination\":\"0.0.0.0/0\",\"destinationType\":\"CIDR_BLOCK\",\"networkEntityId\":\"$IGW\"}]" >/dev/null
fi
SL=$(o network vcn get --vcn-id "$VCN" | q 'print(d["data"]["default-security-list-id"])')
RULES=$(o network security-list get --security-list-id "$SL" | q '
rules=d["data"]["ingress-security-rules"]
def has(p): return any(r.get("protocol")=="6" and (r.get("tcp-options") or {}).get("destination-port-range",{}).get("min")==p for r in rules)
changed=False
for p,desc in ((22,"SSH"),(26600,"PureQoin peer-to-peer")):
    if not has(p):
        rules.append({"protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isStateless":False,"description":desc,"tcpOptions":{"destinationPortRange":{"min":p,"max":p}}}); changed=True
def camel(r):
    out={"protocol":r["protocol"],"source":r["source"],"sourceType":r.get("source-type",r.get("sourceType","CIDR_BLOCK")),"isStateless":r.get("is-stateless",r.get("isStateless",False))}
    if r.get("description"): out["description"]=r["description"]
    t=r.get("tcp-options") or r.get("tcpOptions")
    if t: out["tcpOptions"]={"destinationPortRange":{"min":(t.get("destination-port-range") or t.get("destinationPortRange"))["min"],"max":(t.get("destination-port-range") or t.get("destinationPortRange"))["max"]}}
    i=r.get("icmp-options") or r.get("icmpOptions")
    if i: out["icmpOptions"]={k:v for k,v in (("type",i.get("type")),("code",i.get("code"))) if v is not None}
    return out
print(json.dumps([camel(r) for r in rules]) if changed else "")')
if [ -n "$RULES" ]; then
  log "opening TCP 26600 (and 22) in the default security list"
  o network security-list update --security-list-id "$SL" --force --ingress-security-rules "$RULES" >/dev/null
fi
SUB=$(o network subnet list --compartment-id "$T" --vcn-id "$VCN" --display-name pqn-public | q 'print(next((s["id"] for s in d.get("data",[]) if s["lifecycle-state"]=="AVAILABLE"),""))')
if [ -z "$SUB" ]; then
  log "creating public subnet pqn-public"
  SUB=$(o network subnet create --compartment-id "$T" --vcn-id "$VCN" --display-name pqn-public --cidr-block 10.0.0.0/24 \
        --dns-label pub --route-table-id "$RT" --security-list-ids "[\"$SL\"]" --wait-for-state AVAILABLE | q 'print(d["data"]["id"])')
fi
log "network ready"

# ---- instances ----
live() { o compute instance list --compartment-id "$T" | q '
for i in d.get("data",[]):
    if i["lifecycle-state"] not in ("TERMINATED","TERMINATING"):
        print(i["display-name"], i["id"], i["lifecycle-state"], i["shape"], (i.get("shape-config") or {}).get("ocpus",0))'; }

attempt=0
while :; do
  inv=$(live)
  a1=$(awk '$4=="VM.Standard.A1.Flex"{s+=$5} END{print s+0}' <<<"$inv")
  missing=()
  for n in "${NAMES[@]}"; do grep -q "^$n " <<<"$inv" || missing+=("$n"); done
  [ ${#missing[@]} -eq 0 ] && break
  attempt=$((attempt+1))
  for n in "${missing[@]}"; do
    if awk -v a="$a1" 'BEGIN{exit !(a+1>4)}'; then
      log "refusing to create $n: A1 OCPUs in use would exceed the free 4"; exit 1
    fi
    log "attempt $attempt: launching $n"
    if res=$(oci compute instance launch --compartment-id "$T" --availability-domain "$AD" --display-name "$n" \
          --shape VM.Standard.A1.Flex --shape-config '{"ocpus":1,"memoryInGBs":6}' --image-id "$IMG" \
          --subnet-id "$SUB" --assign-public-ip true --ssh-authorized-keys-file "$SSH_PUB" 2>&1); then
      log "$n accepted"; a1=$(awk -v a="$a1" 'BEGIN{print a+1}')
    elif grep -qi 'capacity' <<<"$res"; then
      log "$n: out of host capacity"
      break   # no point trying the others this round
    elif grep -qE 'NotAuthenticated|TooManyRequests|"status": 5' <<<"$res"; then
      log "$n: transient error, will retry"; break
    else
      log "$n: launch failed:"; printf '%s\n' "$res" | grep -E '"code"|"message"' >&2; exit 1
    fi
  done
  inv=$(live); left=0; for n in "${NAMES[@]}"; do grep -q "^$n " <<<"$inv" || left=$((left+1)); done
  [ $left -eq 0 ] && break
  log "$left server(s) still missing; next try in ${INTERVAL}s"
  sleep "$INTERVAL"
done

log "all four requested; waiting for RUNNING and public IPs"
: >"$OUT"
for n in "${NAMES[@]}"; do
  id=$(live | awk -v n="$n" '$1==n{print $2}')
  until [ "$(o compute instance get --instance-id "$id" | q 'print(d["data"]["lifecycle-state"])')" = RUNNING ]; do sleep 10; done
  ip=$(o compute instance list-vnics --instance-id "$id" | q 'print(d["data"][0]["public-ip"])')
  echo "$n $ip" | tee -a "$OUT"
done
log "done; hosts written to $OUT"
