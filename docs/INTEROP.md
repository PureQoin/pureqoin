# PureQoin TVK/1 interoperability conventions

`docs/PROTOCOL.md` is normative for all consensus objects and wire frames. This
file fixes the **implementation-level conventions** that independent PureQoin
clients in this project share so they can run one devnet together. Nothing here
changes a consensus rule; interpretations of ambiguous rules are in
`DECISIONS.md` (E-01 … E-14) and every client MUST follow them.

## 1. Files

| File | Content |
|---|---|
| `genesis.json` | Exactly `E(genesis)` followed by one `\n`. Chain ID = `H(["genesis",genesis])`. |
| `identity.pub` | `E([account_id, policy])` + `\n` — a validator's public identity (no secrets). The bootstrap script sorts four of these into the genesis. |
| Secret key files | Implementation-defined, local only, never published, never shared between processes. |
| Chain export dir | `genesis.json`; `blocks/NNNNNNNN.tvk` (8-digit zero-padded height, from 1) each containing `E([B,QC])` + `\n`; `states/NNNNNNNN.tvk` optional `E(state)` + `\n` for heights 0..tip (informative only; verifiers must recompute). |

`[B,QC]`: `B=[header,txs]`; `QC` = precommit votes `V=[h,r,"precommit",block_id,validator_id,witness]`, all same h, r, block_id, sorted by validator ID, unique, meeting Q under the set active at h (validators of state h-1).

## 2. Wire (TCP)

* Frame: 4-byte unsigned big-endian length `L` (1 ≤ L ≤ 67108864, checked before
  allocation) then `L` bytes = `E(["TVK1", chain, kind, payload])`. Decoders reject
  non-canonical bytes.
* Each side sends `hello` (`["1", node_id, nonce]`, both 32-byte random hex)
  as its first frame immediately after connecting. A different `chain` in any frame
  ⇒ disconnect. Any other kind before `hello` ⇒ disconnect.
* After `hello`, each side sends `get_tip []`; the reply is `tip [height,block_id,state_root]`.
  If the peer is ahead, sync sequentially with `get_block [height]` → `block [B,QC]`
  (or `error ["not_found"]`), validating QC + full transition for each block.
* Consensus messages:
  * `proposal`: `[P, leader_id, witness]`, `P=[h, r, valid_round, B, pol]`,
    `valid_round` = `none` or integer string `< r`; `pol=[]` if none, else sorted
    unique prevotes for `block_id(B)` at `valid_round` meeting Q. Witness signs
    `D("proposal", chain, [P, leader_id])` with the leader's policy.
  * `vote`: `V=[h, r, phase, target, validator_id, witness]`; witness signs
    `D("vote", chain, [h, r, phase, target, validator_id])`.
  * `commit`: `[B, QC]`, sent by every node when it finalizes a height.
* `tx`: `T` — mempool gossip (advisory).
* Relay: a node forwards each *new, valid* `tx`/`proposal`/`vote`/`commit` to its
  other peers; duplicates are dropped by content ID `H([kind, payload])`. On a new
  connection a validator re-sends its own signed votes and the current proposal for
  the current height (helps late joiners and restarts).
* `error [code]` is advisory (`code` from the permitted charset).

## 3. Devnet layout used by `make devnet`

| Validator | P2P | HTTP (localhost) | Data dir |
|---|---|---|---|
| v0 | 127.0.0.1:26600 | 127.0.0.1:27600 | `devnet/v0` |
| v1 | 26601 | 27601 | `devnet/v1` |
| v2 | 26602 | 27602 | `devnet/v2` |
| v3 | 26603 | 27603 | `devnet/v3` |
| extra / late-join nodes | 26610+ | 27610+ | `devnet/nX` |

Each node is started with: genesis file, listen address, explicit peer list
(`host:port` of all others), its own secret key file (validators only), data dir,
HTTP bind address.

## 4. Read API (HTTP JSON, localhost, not consensus)

`GET /v1/status` → `{"chain","height","mode","root","supply","validators":[...],"peer_count","block_id"}`;
`GET /v1/account/{id}`, `/v1/block/{height}` (`{"height","block_id","block":<canonical B>,"qc":<canonical QC>}`),
`/v1/tx/{txid}` (`{"status":"pending|finalized|unknown",...}`), `/v1/jobs`, `/v1/channels/{id}`,
`/v1/state/{height}` (historical state, canonical), `/v1/genesis` (the genesis manifest bytes; convenience only —
clients must still pin the genesis obtained out-of-band). `POST /v1/tx` body = canonical `T` bytes:
202 admitted (not finalized), 400 invalid, 409 duplicate/stale, 429 backpressure.
Canonical objects inside JSON wrappers are given as the JSON array itself (it is valid JSON).
