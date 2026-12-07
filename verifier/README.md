# pqn_verify — independent TVK/2 chain verifier

`pqn_verify.py` replays a PureQoin TVK/2 chain export from genesis. It checks
every block, transaction, signature, anchor certificate and state root.

## Independence statement

This is a separate implementation of the protocol. It was written only from
these documents:

- `docs/PROTOCOL-TVK2.md` (2.0.0-rc1, T1–T12, including the T4 rule that a
  `sunset` tx may be up to 8,388,608 bytes)
- its base `docs/PROTOCOL.md` (TVK/1 1.0.0-rc1, normative where not replaced)
- the errata readings E-01…E-19 in `DECISIONS.md`
- `docs/INTEROP.md`

No source code of any other PureQoin client (the Rust `core/`, `node/`,
`wallet/`, `worker/`, `benchmarks/`, or the Go client) was opened while
writing it. The main client's reported values are used only by the tests, and
only to compare after the verifier has computed its own result. They are
never used as input.

**TVK/2 only.** TVK/1 support was dropped: a genesis with version `"1"` is
rejected. The TVK/1 verifier is in version control history.

## Running it

```sh
python3 -I verifier/pqn_verify.py fixtures/chain-sample-tvk2 --quiet         # summary only
python3 -I verifier/pqn_verify.py DIR                                        # + per-height report
python3 -I verifier/pqn_verify.py DIR --expect-root HEX [--expect-tip N] [--expect-supply ATOMS]
python3 -I verifier/pqn_verify.py DIR --compare-states    # diff informative states/*.tvk afterwards
python3 -I verifier/test_verifier.py                      # test suite (about 30 s)
```

**Requirements.**

- Python 3, standard library only (tested with 3.14).
- OpenSSL 3.5 or newer libcrypto (tested 3.6.4), which provides SLH-DSA and
  ML-DSA.

The library is looked up in this order:

1. `PQN_LIBCRYPTO` (a full path)
2. `$OPENSSL_DIR/lib*/libcrypto.*`
3. `ctypes.util.find_library("crypto")`
4. common Homebrew and Linux paths

Libraries older than 3.5 are skipped. On macOS the system `/usr/lib/libcrypto`
stub is never loaded.

**Exit status.**

- `0`: everything verified.
- `1`: a verification failure. `summary.error` gives `{height, code, message}`.
- `2`: an environment problem, such as no suitable libcrypto or a failed
  built-in self-check.

**Report** (stdout, JSON):

- `summary`:
  - chain: `ok`, `protocol`, `chain`, `genesis_root`, `tip`, `tip_block_id`,
    `time` (header time of the tip)
  - balances and root: `final_supply`, `final_pool`, `final_root`
  - anchors and sunset: `anchored_height`, `anchor` (last and pending target),
    `sunset`
  - set and counts: `mode`, `validators`, `accounts`, `open_jobs`,
    `open_channels`, `blocks_verified`, `txs_verified`
  - signatures: `signatures.verified` is the number of OpenSSL verifications
    that succeeded. They are broken down by suite 1–5 and by kind (`tx`,
    `consent`, `recovery`, `channel`, `evidence`, `sunset`, `anchor`, `qc`),
    plus cache hits.
  - run info: `states_compared`, `diagnostics`, `elapsed_seconds`, the OpenSSL
    version and path.
- `heights[]` (omitted with `--quiet`): one entry per block with:
  - identity: `height`, `block_id`, `time`, `proposer`
  - transactions and money: `txs`, `fees`, `issuance`, `supply`, `pool`
  - state: `state_root`, `mode`, `anchored_height`
  - QC: `qc_round` and `qc_signers`
  - events, where they occur: `epoch` (membership outcome, released exits),
    `jobs` (time-rule events with the check value), `anchor` (certified or
    pending).

**Results on the fixtures** (Apple M4 Max). All final values equal the main
client's.

| Fixture | Blocks | Txs | Signatures verified | Time |
|---|---:|---:|---:|---:|
| `chain-sample-tvk2` | 18 | 2 | 73 | 0.1 s |
| `chain-sample-tvk2-full` | 81 | 58 | 345 | 0.3 s |
| `chain-sample-tvk2-sunset` | 22 | 13 | 135 | 0.3 s |

- `chain-sample-tvk2`: root `36f93ef6d984b715…`, supply 8,523,200,000,
  anchored height 13.
- `chain-sample-tvk2-full` (regenerated fixture): matches `expected.json`.
  Root `2fa657c5…`, supply 132,000,000,000, anchored height 54, sunset `[4]`,
  stake mode.
- `chain-sample-tvk2-sunset`: root `ecb9e4de…`, sunset `[2,3,5]`, anchored
  height 17. QCs are signed with SLH-DSA from h=17.
- The informative tip state files present are byte-identical to the
  recomputed state.

## What it checks

1. **Codec (TVK/1 §1).**
   - A strict decoder of its own (a regex tokenizer plus a state machine)
     accepts only nested arrays of strings over `[A-Za-z0-9_.:-]`.
   - Depth is at most 16 and strings are at most 8,388,608 characters.
   - Decoding then re-encoding must reproduce the input bytes, and files must
     be `E(x)` plus exactly one `\n`.
   - Integer fields must be canonical u64, and hex fields must be lowercase
     with the exact length.
   - `H` is `sha512 || sha3_512` from `hashlib`. Signatures are made over
     `E(["TVK2",tag,chain,obj])` (T1).
2. **Genesis (T3, E-08).** Genesis is
   `["2",label,genesis_time,[anchor_ms,dispute_ms,verify_ms],validators]`:
   - the label is 1–32 characters and begins with `test-`
   - each param is within its T3 range
   - there are exactly four validators `[id,[["5",pk]],[["1",pk],["2",pk]]]`,
     sorted strictly by ID, with all keys unique.

   The chain ID is `H(["genesis",G])`. The genesis accounts are created with
   policy = anchor policy, recovery `none` and vkeys = [vote, anchor].
   Validators get weight 1, the time is `genesis_time`, and the anchor is
   `[0, H(["genesis-block",chain]), 0, none]`.
3. **Header (T5)**, 11 fields:
   - version and height
   - `time > prior.time`
   - `parent` is the previous block ID
   - `old_root` is the prior state root
   - `tx_root = H(["txs",txs])`
   - `set_root = H(["validators",prior.validators])`
   - `proposer = validators[(h-1) mod N]` of the prior set
   - `anchor_root = H(["anchor",anchor_cert])`
   - `issuance = min(Δt, 60000) × max(5000, 100000 >> min(era,63))`, with the
     era taken from `prior.time − genesis_time`
   - `new_root` equals the recomputed root
   - limits: E(B) ≤ 32 MiB, ≤ 4096 txs, at most 64 registrations per block,
     E(T) ≤ 524,288 bytes (8,388,608 for `sunset`).

   The file sequence must have no gaps.
4. **Transactions (T4, T8, T9)**, all 20 kinds.
   - **Common rules:**
     - txs sorted by txid and unique
     - one tx per sender per block (E-11)
     - expiry in `[h, h+1000]`
     - exact nonce, policy_version and fee
     - `extra=[]` except for `rotate`, `set_recovery`, `recover` and
       `validator_keys`.

     Every witness goes through T2 `Verify`. It fails if the policy is not
     live (all its suites sunset), and otherwise every signature is required.
     Policies follow T2: 1–2 entries, sorted, exact key lengths, and never two
     lattice suites.
   - **Accounts and recovery:**
     - `register` (`[policy,recovery]`).
     - `pay`.
     - `rotate`: only the open-channel prohibition and a live consent witness
       (see DISAGREEMENTS A-1).
     - `set_recovery`: reveals the hash-only `rpolicy` plus a `recovery`-tag
       witness when a commitment exists.
     - `recover`: the tx witness is verified under the revealed `rpolicy`, plus
       the consent of the new policy; the commitment is unchanged.
   - **Validators:**
     - `validator_keys` (T3 shapes; not while active, bonded or exiting). The
       anchor consent is always checked. The vote consent is checked only
       while the vote policy is live; while it is not, it must be `[]`. After a
       suite-5 sunset new validators can still declare keys.
     - `bond` requires vkeys.
     - `unbond`.
     - `evidence`: the historical set of state h_old−1 (E-09), the T6 signing
       policy under the current sunset, and the E-02 offence ID.
     - `sunset`: a cert sorted and unique under the current set's anchor
       policies, meeting weighted Q; never both 1 and 2.
   - **Jobs:**
     - `job_open`: time-based deadline window and E-03 match rules. Tasks are
       `sum-v1`, `sat-v1` (all size limits) or `infer-v1` (model, prompt,
       max_tokens, verifier, check_ppm, collateral, verify_fee). The infer-v1
       verifier must differ from both the worker and the sponsor.
     - `job_accept`, `job_claim` (sum-v1 exact result E-12, sat-v1 assignment
       checked on-chain, infer-v1 → `claimed`), `job_verify` (pass/fail
       payouts) and `job_refund` (accepted collateral goes to the sponsor).
   - **Channels:** `channel_open`, `channel_close` (joint witness or A-only
     refund close; `close_deadline = time + dispute_ms`), `channel_challenge`,
     `channel_reveal` (`H(["preimage",p])`, before the lock expiry) and
     `channel_settle`. Settle comes after `close_deadline` and after the
     expiry of every unrevealed lock; locks are paid by direction and
     reveal. Locks are
     validated: sorted unique hashes, at most 64, and `balance_a + balance_b +
     Σ locks = deposit`.

   Any failing tx makes the whole block invalid (E-01).
5. **End of block (T5 order).**
   1. Fees go to the proposer.
   2. When `h%20==0`, the T7 membership update runs, then mature exits are
      released. Eligibility needs a live account policy and a live anchor
      policy; the vote policy may be sunset. E-13 applies when the update
      stalls.
   3. The T8 job time rules run in job ID order:
      - A job claimed at h−1 uses `check = int(H(["check",parent,jobid])[:16],16) mod 10^6`
        and is either paid or moved to `verifying`.
      - A `verifying` job past its deadline is paid.
   4. The anchor certificate is processed:
      - the target must equal the prior pending target
      - signers belong to `prior.validators` and meet weighted Q
      - anchor-policy signatures cover `D("anchor",chain,[h,id])`.
   5. Then the anchor point: if `h ≥ 2` and a window boundary was crossed,
      pending becomes `(h−1, parent)`.
   6. Mint R (80 % to the proposer, the rest to the pool), then set the height
      and time.
6. **Invariant.** After every block,
   `supply == Σ(liquid+bond) + pool + Σ job escrow + Σ channel deposit`, where
   a job's escrow is reward + match + verify_fee + collateral once accepted.
   Every credit is checked against 2^64−1.
7. **QC (T6, E-10, E-15).**
   - All votes are precommits for `(h, r, block_id)`.
   - Signers are sorted by ID, unique, and members of the set of state h−1.
   - Each signature is verified under the validator's **signing policy**: the
     vote policy if it is live under the prior state's sunset set, otherwise
     the anchor policy.
   - The quorum is weighted: `3·Σw > 2·total`.
   - Any bad vote rejects the whole QC.

## How it is independent

- **Different language and code path.** It is Python, not Rust or Go. The
  codec, hashing glue, state machine, block, QC and anchor rules, and the
  report are all written separately, from the documents only.
- **Hashes.** It uses Python `hashlib`.
- **Signatures.** The one shared component is OpenSSL libcrypto (≥ 3.5) for
  FIPS 205 SLH-DSA and FIPS 204 ML-DSA. Implementing those primitives from
  scratch is forbidden by T2.
  - The binding is a separate, minimal ctypes wrapper:
    `EVP_PKEY_new_raw_public_key_ex`, `EVP_PKEY_CTX_new_from_pkey`,
    `EVP_SIGNATURE_fetch`, `EVP_PKEY_verify_message_init` and
    `EVP_PKEY_verify`.
  - It uses the pure interface with an empty context.
  - Only the five registry algorithm names can reach OpenSSL.
  - It is checked against NIST ACVP vectors:
    - SLH-DSA (`fixtures/kat/`): sigVer/sigGen, external/pure.
    - ML-DSA (`verifier/kat/ml-dsa-acvp-subset.json`): all 45 external/pure
      sigVer cases (36 negative) and 12 sigGen cases for ML-DSA-44/65/87. The
      provenance URL, vsId and source SHA-256 are inside the file.
  - A binding that accepted everything, or used a wrong context, would fail
    these checks.
- **No node data used as input.** `states/*.tvk` and `expected.json` are only
  compared after recomputation.

## Tests (`test_verifier.py`, 71 tests, about 30 s)

- **Codec and vectors.** Spec hash vectors, equivalence with `json.dumps`,
  non-canonical rejections, the depth limit and u64 syntax. Also the T5
  issuance cases (cap, eras, tail, prior < genesis), sat-v1 bit layout and
  unused bits, and the T2 policy and liveness rules.
- **KATs.** The SLH-DSA and ML-DSA ACVP vectors described above, plus a
  sign/verify round trip for suites 1, 3, 4 and 5 with tamper, wrong-message,
  context and cross-algorithm rejections.
- **Fixtures.**
  - The small fixture is checked against the main client's tip, root prefix,
    supply and anchored height. Its supply is recomputed independently from
    header times, and its state file is compared.
  - `-full` is compared field by field with `expected.json` and must cover
    all 20 kinds.
  - `-sunset` checks the QC suites around the suite-5 sunset.
  - The CLI exit codes are checked.
- **Fixture tamper tests** run on real-file copies:
  - QC: flipped signature, below quorum, duplicate signer, QC from another
    block, a vote-key QC after a sunset (`qc_signing_policy`).
  - Transactions: pay amount changed, with and without the forger
    recomputing `tx_root`; a sunset-cert signature flipped.
  - Header: wrong `new_root`, `old_root`, issuance, time, proposer,
    `set_root`.
  - Anchor cert: signature flipped, with and without `anchor_root`
    recomputed; below quorum; dropped; moved to a block without a pending
    target.
  - File and genesis: non-canonical bytes, a missing newline, genesis
    variants (other chain, non-`test-` label, version `"1"`, `anchor_ms` out
    of range, reused key, bad vote policy), a block gap.
- **Synthetic devnet** (26 blocks), built in the tests with fresh OpenSSL
  keys and real ML-DSA and SLH-DSA signatures. Real signatures are used
  everywhere except the state-unit tests below. It covers:
  - all 20 kinds
  - an anchor certificate
  - set_recovery in both forms, and recover after the suite-3 sunset
  - all job outcomes: sum, sat, infer verify fail, unsampled payment, verify
    timeout, refund of open and of accepted jobs
  - a hash-lock channel with close, reveal, challenge and settle, plus a
    refund close
  - evidence and slashing
  - the stake transition at h=20 including a `validator_keys` account
  - sunset of suites 3 and 5, with QCs on anchor keys afterwards.

  Balances are asserted against hand-computed values. More than 60 negative
  variants are built from snapshots, for example:
  - txs reordered; duplicate sender
  - QC below quorum (weighted), unknown signer, modified signature, or signed
    with the sunset vote suite
  - bad anchor certs (signature, target, quorum, outsider)
  - size limits (524,288 vs 8,388,608 for `sunset`) and the 65-registration
    limit
  - nonce, fee, expiry, policy_version, witness, funds and extra
  - rotate with an open channel or to a dead policy
  - every recovery failure mode
  - validator_keys while bonded or active, and its consents before and after
    the suite-5 sunset (vote consent required, then required to be `[]`;
    anchor consent always required)
  - duplicate evidence, and lattice evidence after the suite-5 sunset
  - sunset quorum and repeats
  - wrong sum and sat results, wrong worker or verifier, deadlines, stake-mode
    match
  - stale challenge, wrong preimage, early settle (before the deadline, or
    before an unrevealed lock expires), late challenge, refund close by B, bad
    sums, half a joint witness
  - an infer-v1 verifier equal to the worker or the sponsor.
- **State units:** sunset cannot remove both hash suites, exit release,
  membership liveness (a sunset vote suite still qualifies), settle lock
  directions. These use a stub signer that
  is clearly labelled as simulation.

The synthetic chain computes `new_root` with the verifier's own transition, so
it tests rule behaviour, not cross-client agreement. Cross-client agreement
comes from the three fixtures.

## Limitations

- It verifies the finalized export (`[B,QC]` per height), not the consensus
  process. Proposals, prevotes, locks, round changes, anchor gossip and T8.1
  inference re-execution are not in an export.
- It trusts `genesis.json` as the manifest. Pin `summary.chain` and the final
  root (`--expect-root`) against independently obtained values.
- It handles a single linear export: no fork choice, and no snapshot or
  checkpoint import.
- Signature verification shares OpenSSL with the other clients, which is a
  common-mode risk. The ACVP KATs reduce this risk but do not remove it.
- The whole state is held in memory, and verification is single-threaded.
- Paths not discriminated by fixture data, and the spec ambiguities, are
  listed in `DISAGREEMENTS.md`.
