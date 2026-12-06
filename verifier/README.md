# pqn_verify — independent TVK/1 chain verifier

`pqn_verify.py` replays a PureQoin TVK/1 chain export from genesis and checks
every block, transaction, signature and state root. It is a separate
implementation of the protocol. It was written only from `docs/PROTOCOL.md`
(1.0.0-rc1, SHA-256 `e576ee91…4034`), the errata interpretations E-01…E-14 in
`DECISIONS.md`, `docs/INTEROP.md` and the companion checks printed after the
protocol in `docs/MASTER-PROMPT.md`. No Rust source in this repository was
read while writing it.

## Running it

```sh
python3 -I verifier/pqn_verify.py fixtures/chain-sample              # full JSON report
python3 -I verifier/pqn_verify.py fixtures/chain-sample --quiet      # summary only
python3 -I verifier/pqn_verify.py DIR --expect-root HEX [--expect-tip N] [--expect-supply ATOMS]
python3 -I verifier/pqn_verify.py DIR --compare-states               # diff informative states/*.tvk
python3 -I verifier/test_verifier.py                                 # test suite
```

Requirements: Python 3 (standard library only; tested with 3.14) and OpenSSL
3.5 or newer libcrypto, which provides SLH-DSA. The library is looked up in
this order: `PQN_LIBCRYPTO` (a full path), then `$OPENSSL_DIR/lib*/libcrypto.*`,
then `ctypes.util.find_library("crypto")`, then common Homebrew and Linux paths.
Libraries older than 3.5 are skipped. On macOS the system
`/usr/lib/libcrypto` stub is never loaded.

Exit status: `0` means everything verified. `1` means a verification failure:
the report's `summary.error` gives `{height, code, message}`. `2` means an
environment problem, such as no suitable libcrypto or a failed built-in
self-check.

Report (stdout, JSON):

- `summary`: `ok`, `chain`, `genesis_root`, `tip`, `tip_block_id`,
  `final_supply`, `final_pool`, `final_root`, `mode`, `validators`,
  `blocks_verified`, `txs_verified`, `signatures` (OpenSSL verifications that
  succeeded, broken down by suite and by kind (tx, consent, channel, evidence,
  qc), plus cache hits), `diagnostics`, `elapsed_seconds` and the OpenSSL
  version.
- `heights[]` (omitted with `--quiet`): one entry per height with `height`,
  `block_id`, `proposer`, `txs` (txid, type, sender), `fees`, `issuance`,
  `supply`, `pool`, `state_root`, `mode`, `qc_round` and `qc_signers`. Heights
  that are multiples of 20 also carry an `epoch` entry: candidates, whether the
  set transitioned or stalled, and released exits.

On `fixtures/chain-sample` the run takes about 2.5 s: 117 blocks, 20
transactions covering all 13 types, and 746 SLH-DSA verifications (702 QC, 32
tx, 2 consent, 6 channel, 4 evidence). The final root and supply match
`MANIFEST.json`. With `--compare-states`, every informative state file is
byte-identical to the state the verifier recomputed.

## What it checks

1. **Codec (§1).** A strict decoder of its own, a regex tokenizer plus a
   state machine. It accepts only nested arrays of strings over
   `[A-Za-z0-9_.:-]`: no whitespace, escapes, numbers, objects or trailing
   bytes. Depth is at most 16 (the outermost array counts as 1) and strings are
   at most 8,388,608 characters. Decoding then re-encoding must reproduce the
   input bytes. Files must be `E(x)` plus exactly one `\n`. Integer fields
   must be canonical u64, and hex fields must be lowercase with the exact
   length. `H` is `sha512 || sha3_512` from `hashlib`. A self-check runs at
   startup and covers the spec vectors for `H(["txs",[]])` and the empty
   state, plus sum-v1.
2. **Genesis (§3, E-08).** Arity, label of 1–32 characters beginning with
   `test-`, exactly four validators sorted strictly by ID, dual policies, and
   no public key reused. The chain ID is `H(["genesis",G])`. The genesis state
   has zero balances, weight-1 validators and `bootstrap` mode. The parent of
   block 1 is `H(["genesis-block",chain])`.
3. **Block header (§5)** for each block:
   - version and height (h = previous + 1, matching the file name)
   - `parent` is the previous block ID
   - `old_root` is the prior state root
   - `tx_root = H(["txs",txs])`
   - `set_root = H(["validators",prior.validators])`
   - `proposer = validators[(h-1) mod N]` of the prior set
   - `issuance = R(h)`, with the exponent capped before the shift
   - `new_root` equals the recomputed root
   - size limits: E(B) at most 32 MiB, at most 256 txs, E(T) at most 512 KiB,
     at most 16 registrations per block.

   The file sequence `00000001.tvk…` must have no gaps.
4. **Transactions (§4, §8, §9).** Arity and types; sorted by txid and unique;
   at most one tx per sender, with `register` counted (E-11); expiry in
   `[h, h+1000]`; exact nonce, policy_version and fee; `extra=[]` except for
   `rotate`. Each of the 13 types is implemented from the spec text:
   - `rotate`: the E-04 transitions and prohibitions; the E-05 consent witness.
   - `evidence`: verified against the historical set, validators of state
     `h_old-1` (E-09); the offence ID is `H(["offence",offender,h_old,round,phase])`
     (E-02); slashes `floor(bond/2)` into the pool.
   - `job_open`: the E-03 match rules, with no stake-mode match.
   - `job_claim`: the result is checked as a 4-string array against sum-v1
     (E-12).
   - Channels: refund close (seq 0, by A only, `W=[]`), challenge window and
     seq ordering, settle after the deadline, and pinned policies.

   Any failing tx makes the whole block invalid (E-01). The fee comes out of
   liquid before the action.
5. **End of block (E-14).** Fees go to the header proposer. When `h%20==0`,
   membership is updated (§7, E-13: the prior set and its weights are kept if
   the inequality fails), then mature exits that are not in the new set are
   released. Then R is minted: `floor(4R/5)` to the proposer and the rest to
   the pool. Finally the height is set.
6. **Invariants.** After every block, `supply == Σ(liquid+bond) + pool + Σ job (reward+match) + Σ channel deposit`.
   Every credit is checked against 2^64−1.
7. **Signatures (§2) and QC (§6, E-10).** Every tx witness, rotate consent
   witness, both channel joint witnesses and both evidence votes are verified
   against `D(tag,chain,obj)=E(["TVK1",tag,chain,obj])`. Every QC vote must
   be a precommit for `(h, r, block_id)` with the same `r` throughout. Votes
   must be sorted by validator ID and unique, each from a member of the set
   active at h (validators of state h-1), and every signature must be valid.
   The quorum is weighted: `3*Σw > 2*total`. Witnesses must match the policy
   exactly in suite order and signature length (49856 or 29792 bytes).

## How it is independent

- **Different language and code path.** It is Python, not Rust. The codec,
  hashing glue, state machine, block and QC rules, and report are all written
  separately, from the documents only.
- **Hashes.** It uses Python `hashlib` (CPython's own HACL*/OpenSSL backends).
  The node uses RustCrypto `sha2`/`sha3` (per DECISIONS.md).
- **Signatures.** The one shared component is OpenSSL libcrypto (≥ 3.5) for
  FIPS 205 SLH-DSA. Implementing that primitive from scratch is forbidden by
  §2. The binding is a separate, minimal ctypes wrapper:
  `EVP_PKEY_new_raw_public_key_ex`, `EVP_PKEY_CTX_new_from_pkey`,
  `EVP_SIGNATURE_fetch`, `EVP_PKEY_verify_message_init` and `EVP_PKEY_verify`.
  It runs in pure mode with an empty context (no params passed). Only the
  names `SLH-DSA-SHA2-256f` and `SLH-DSA-SHAKE-256s` can reach OpenSSL. The
  test suite checks this binding against the NIST ACVP sigVer and sigGen
  vectors for both parameter sets in `fixtures/kat/` (positive and negative
  cases, with contexts), so a binding error that accepts everything would be
  caught.
- **No node data used as input.** `states/*.tvk` and `MANIFEST.json` are never
  inputs to the transition. The states are only diffed after recomputation
  (`--compare-states`), and the manifest is only used by the tests.

## Tests (`test_verifier.py`)

- **Codec.** Spec vectors, equivalence with `json.dumps`, many non-canonical
  rejections, depth limit, u64 syntax and issuance. Also the companion checks:
  canonical bytes, rewards, and the channel rules for 700/300 vs 701/300 and
  seq 2 vs seq 1. The channel checks use a stub signer labelled as simulation.
- **SLH-DSA KATs.** The external/pure NIST ACVP vectors.
- **Fixture.** Full replay against MANIFEST (chain, tip, tip block ID, root,
  supply). Supply is 2 PQN after block 1, 8 PQN after block 4, and 2 PQN × h
  throughout. All 13 tx types are seen. State files match. Signature counts
  are checked. The CLI exit codes for `--expect-root` and `--expect-supply`
  are checked.
- **Negative.** These run on mutated real-file copies in a temp dir. Each must
  fail with a specific code at a specific height:
  - QC signature byte flipped (`qc_signature`)
  - QC with 2 of 4 signers (`qc_quorum`)
  - duplicated QC signer (`qc_duplicate`)
  - QC from another block (`qc_mismatch`)
  - tampered pay amount with `tx_root` recomputed by the forger (`tx_witness`);
    without recomputation it fails as `tx_root`
  - wrong issuance (`issuance`)
  - wrong proposer (`proposer`)
  - wrong `new_root` (`new_root`)
  - whitespace inserted into a block file (`noncanonical`); missing final
    newline (`noncanonical`)
  - a different valid genesis label, which gives a different chain ID
    (`parent` at height 1)
  - a non-`test-` label (`genesis`, E-08)
  - a missing block 20 (`gap`)
  - CLI exit code 1 with a structured error.

## Limitations

- It verifies the finalized export (`[B,QC]` per height), not the consensus
  process: proposals, prevotes, locks and round changes are not in an export.
  The fixture's MANIFEST says its QCs are genuine signatures but were not
  produced by distributed voting. No verifier can tell that from the data.
- It trusts `genesis.json` as the manifest. Compare `summary.chain` and
  `summary.genesis_root` with an independently obtained value, and pin the
  final root with `--expect-root`.
- It handles a single linear export only. There is no fork choice, no
  conflicting-commit detection across exports, and no snapshot or checkpoint
  import (full replay only).
- Signature verification shares OpenSSL with the node, which is a
  common-mode risk for SLH-DSA bugs. The KATs reduce this risk but do not
  remove it.
- The whole state is held in memory, which is fine for the test-profile limits.
  Verification is single-threaded: about 2.5 s for the 117-block fixture.
- Fixture coverage: the sample chain does not exercise exit release, refund
  close, single→single rotation or most failure paths. Agreement with the
  primary implementation on those paths is therefore unverified by data. The
  negative tests and companion checks cover parts of them.
- Interpretations not settled by PROTOCOL.md or DECISIONS.md are listed in
  `DISAGREEMENTS.md`.
