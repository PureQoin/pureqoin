#!/usr/bin/env bash
# make verify (TVK/2): export genesis + all finalized blocks/QCs/anchor certificates from a running node and
# replay them with (a) the Rust `pqn verify` and (b) the independent Python verifier.
source "$(dirname "$0")/common.sh"
ensure_built
OUT="$DEVNET/export"; rm -rf "$OUT"
"$PQN" --node "$(api "${NODE_IDX:-2}")" export --out "$OUT" --genesis "$DEVNET/genesis.json"
R=$("$PQN" verify "$OUT"); echo "rust:   $R" | cut -c1-300
P=$(python3 -I "$ROOT/verifier/pqn_verify.py" "$OUT" --quiet)
python3 -I - "$R" "$P" "$EVID/verify.json" <<'PY'
import json,sys
r=json.loads(sys.argv[1]); p=json.loads(sys.argv[2])
s=p.get('summary',p)
pr=s.get('final_root')
ps=str(s.get('final_supply') or s.get('supply'))
out={"rust":{"ok":r["ok"],"tip":r["tip"],"root":r["state_root"],"supply":r["supply"],"anchored_height":r["anchored_height"],"sunset":r["sunset"],"signatures":r["signatures_verified"]},
     "python_independent":{"ok":s.get('ok',p.get('ok')),"tip":s.get('tip'),"root":pr,"supply":ps,"anchored_height":s.get('anchored_height'),"signatures":s.get('signatures',{}).get('verified')}}
out["agree"]= out["rust"]["root"]==pr and out["rust"]["supply"]==ps and out["rust"]["tip"]==s.get('tip') and out["rust"]["anchored_height"]==s.get('anchored_height')
json.dump(out,open(sys.argv[3],'w'),indent=1)
print(json.dumps(out,indent=1))
sys.exit(0 if out["agree"] and r["ok"] else 1)
PY
