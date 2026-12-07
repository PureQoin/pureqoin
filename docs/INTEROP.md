# PureQoin TVK/2 interoperability conventions

`docs/PROTOCOL-TVK2.md` (with `docs/PROTOCOL.md` as its base) is normative for all
consensus objects and wire frames. This file fixes the **implementation-level
conventions** that independent PureQoin clients in this project share so they can run
one devnet together. Nothing here changes a consensus rule; readings of ambiguous rules
are in `DECISIONS.md` and every client MUST follow them. (The TVK/1 version of this file
is in git history at tag `tvk1-final`.)

## 1. Files

| File | Content |
|---|---|
| `genesis.json` | Exactly `E(genesis)` + `\n`, genesis = `["2",label,genesis_time,[anchor_ms,dispute_ms,verify_ms],validators]`. Chain ID = `H(["genesis",genesis])`. |
| `identity.pub` | `E([account_id, policy, vkeys])` + `\n`; `vkeys` = `[]` or `[vote_policy, anchor_policy]`. A validator's public identity (no secrets). The bootstrap script sorts four validator identities into the genesis as `[id, vote_policy, anchor_policy]`. For a genesis validator, `policy` equals `anchor_policy`. |
| Secret key files | Implementation-defined, local only, never published, never shared between processes. |
| Chain export dir | `genesis.json`; `blocks/NNNNNNNN.tvk` (8-digit zero-padded height, from 1) each containing `E([B,QC])` + `\n`; `states/NNNNNNNN.tvk` optional `E(state)` + `\n` (informative only; verifiers recompute). |

`[B,QC]`: `B=[header,txs,anchor_cert]`; `QC` = precommit votes
`V=[h,r,"precommit",block_id,validator_id,witness]`, all same h, r, block_id, sorted by
validator ID, unique, meeting Q under the set active at h (validators of state h−1), each
signed with the validator's signing policy (vote policy, or anchor policy once the vote
suite is sunset; T6).

## 2. Wire (TCP)

* Frame: 4-byte unsigned big-endian length `L` (1 ≤ L ≤ 67108864, checked before
  allocation) then `L` bytes = `E(["TVK2", chain, kind, payload])`. Decoders reject
  non-canonical bytes.
* Each side sends `hello` (`["1", node_id, nonce]`, both 32-byte random hex) as its first
  frame immediately after connecting. A different `chain` in any frame ⇒ disconnect. Any
  other kind before `hello` ⇒ disconnect.
* After `hello`, each side sends `get_tip []`; the reply is `tip [height,block_id,state_root]`.
  If the peer is ahead, sync sequentially with `get_block [height]` → `block [B,QC]`
  (or `error ["not_found"]`), validating QC + full transition for each block.
* Consensus messages (shapes and tags as TVK/1):
  * `proposal`: `[P, leader_id, witness]`, `P=[h, r, valid_round, B, pol]`. Witness signs
    `D("proposal", chain, [P, leader_id])` with the leader's signing policy.
  * `vote`: `V=[h, r, phase, target, validator_id, witness]`; witness signs
    `D("vote", chain, [h, r, phase, target, validator_id])`.
  * `commit`: `[B, QC]`, sent by every node when it finalizes a height.
  * `anchor_sig`: `[target_height, target_id, validator_id, witness]`; witness signs
    `D("anchor", chain, [target_height, target_id])` with the validator's anchor policy.
    Validators sign the pending anchor target of their latest finalized state and gossip it;
    a round-0 proposer includes `[target_height,target_id,sigs]` once it holds Q weight.
* `tx`: `T` — mempool gossip (advisory).
* Relay: a node forwards each *new, valid* `tx`/`proposal`/`vote`/`commit`/`anchor_sig` to its
  other peers; duplicates are dropped by content ID `H([kind, payload])`. On a new connection
  a validator re-sends its own signed votes and the current proposal for the current height.
* **Pacing (all clients, so mixed networks start rounds together):** after a local commit a
  node enters round 0 of the next height when (a) ≥ 500 ms have passed and its mempool holds
  a transaction, or (b) a valid proposal or vote for that height arrives and ≥ 500 ms have
  passed, or (c) the heartbeat elapses (devnet 5 s, default 30 s). A fresh proposal's block
  time is `max(prior.time+1, local clock ms)`; validators ignore a fresh proposal whose block
  time is more than 2000 ms ahead of their clock (its round then times out to a nil prevote).
* `error [code]` is advisory.

## 3. Devnet layout used by `make devnet`

| Validator | P2P | HTTP (localhost) | Data dir |
|---|---|---|---|
| v0 | 127.0.0.1:26600 | 127.0.0.1:27600 | `devnet/v0` |
| v1 | 26601 | 27601 | `devnet/v1` |
| v2 | 26602 | 27602 | `devnet/v2` |
| v3 | 26603 | 27603 | `devnet/v3` |
| extra / late-join nodes | 26610+ | 27610+ | `devnet/nX` |

Each node is started with: genesis file, listen address, explicit peer list (`host:port` of
all others), its own secret key file (validators only), data dir, HTTP bind address,
heartbeat (ms).

## 4. Read API (HTTP JSON, localhost, not consensus)

* `GET /v1/status` → `{"chain","height","mode","root","supply","validators":[...],"peer_count","block_id","time","anchored_height","sunset":[...]}` (`supply`, `time` as decimal strings).
* `GET /v1/account/{id}` → `{"account": <canonical account array>, "height", ...}`; clients
  MUST read nonce/policy_version from the canonical `account` array
  `[id,liquid,bond,nonce,policy_version,policy,exit_height,recovery,vkeys]`.
* `GET /v1/block/{height}` → `{"height","block_id","block":<canonical B>,"qc":<canonical QC>,"finality":"final|anchored"}`.
* `GET /v1/tx/{txid}` → `{"status":"pending|finalized|unknown","finality":"final|anchored",...}`.
* `GET /v1/state/{height}` → `{"height","root","supply","time","anchored_height"}`; the full
  canonical `"state"` is included only for the current tip (nodes keep periodic snapshots).
* `GET /v1/jobs`, `/v1/channels/{id}`, `/v1/genesis` (convenience only; clients must pin the
  genesis obtained out-of-band). `POST /v1/tx` body = canonical `T` bytes: 202 admitted (not
  finalized), 400 invalid, 409 duplicate/stale, 429 backpressure.

Canonical objects inside JSON wrappers are given as the JSON array itself (it is valid JSON).
