# Disagreements and open interpretations (independent verifier, TVK/2)

Scope: `pqn_verify.py` replaying three TVK/2 exports. The verifier was written
only from these documents:

- `docs/PROTOCOL-TVK2.md` 2.0.0-rc1 (T1–T12, including the later T4 sunset
  size rule)
- `docs/PROTOCOL.md` 1.0.0-rc1, where TVK/2 does not replace it
- `DECISIONS.md` (E-01…E-19 where still applicable)
- `docs/INTEROP.md`

No client source code was read. The main client's values (`expected.json`,
the task statement) were compared only after the verifier had computed its
own.

## 1. Fixtures vs. specification: no disagreement found

| Fixture | Blocks | Txs | Final root (prefix) | Supply (atoms) | Anchored | Sunset |
|---|---:|---:|---|---:|---:|---|
| `chain-sample-tvk2` | 18 | 2 | `36f93ef6d984b715` | 8,523,200,000 | 13 | — |
| `chain-sample-tvk2-full` (regenerated) | 81 | 58 | `2fa657c5de53a259` | 132,000,000,000 | 54 | 4 |
| `chain-sample-tvk2-sunset` | 22 | 13 | `ecb9e4de87054bc8` | 4,472,900,000 | 17 | 2, 3, 5 |

Every block verifies:

- header commitments, time and time-based issuance
- the proposer schedule
- every transaction rule and every signature
- anchor certificates and anchor points
- the job time rules
- the weighted QC quorum, with the T6 signing policy
- the supply invariant after every block.

On the agreement with the main client:

- The `full` fixture's `expected.json` (root, supply, pool, time, anchored
  height, mode, sunset, validator count, tx kinds) equals the verifier's
  result in every field.
- The small fixture reaches the root and supply that the main client
  reported.
- The informative tip state files of the small and sunset fixtures are
  byte-identical to the recomputed states.

**The agreement is meaningful.** The verifier was replayed with deliberately
altered readings (re-run on the regenerated full fixture). Each alternative
below is rejected by data:

| Alternative reading | Result |
|---|---|
| QC signing policy chosen from the *post-block* sunset set | sunset fixture rejected at h=16, `qc_signing_policy` |
| sat-v1 bit numbering MSB-first instead of bit i = 2^i | full fixture rejected at h=27, the claim fails |
| infer-v1 check outcome inverted (pay iff check < check_ppm) | full rejected at h=31, `new_root` |
| no job time rules | full rejected at h=31, `new_root` |
| verify deadline from `dispute_ms` instead of `verify_ms` | full rejected at h=31, `new_root` |
| refund of an *accepted* job returns collateral to the worker | full rejected at h=50, `new_root` |
| settle ignores reveals | full rejected at h=56: `tx_rule`, because the lock has not expired and the new T9 rule applies (`new_root` before that rule existed) |
| job escrow without collateral | full rejected at h=29, `supply_invariant` |
| anchor point also at h=1 | small and full rejected at h=1 |
| anchor point at every block | small rejected at h=2 |

**Not discriminated by the fixtures.** The verifier and the main client may
still differ on these paths without the data showing it:

- The 60 s issuance cap: no fixture has a gap longer than 60 s.
- The exact check value `H(["check",…])`: the full fixture only uses
  `check_ppm` 0 or 1,000,000, so any check value in [0, 10^6) gives the same
  outcome.
- Unrevealed locks at settle: the one lock in the fixtures was revealed and
  is settled before its expiry. That checks that a revealed lock is exempt
  from the T9 expiry condition, but not the unrevealed-lock refund or the
  rejection of an early settle.
- The liveness condition in membership.
- The T8 rule that the infer-v1 verifier must differ from the sponsor.
- Evidence after a vote-suite sunset.
- `set_recovery` with an existing commitment (the `recovery` tag).
- Rotate prohibitions (A-1 below).
- Exit release: the unbond matures at h=2081.
- Every invalid-transaction path.

The synthetic unit chain in `test_verifier.py` exercises these paths, but it
only checks the verifier against itself and the expectations hand-written in
the tests.

## 2. Specification ambiguities (proposed errata candidates)

Each item records the reading the verifier implements.

**Status (coordinator ruling, 2026-12-08):**

- Resolved by normative changes to `docs/PROTOCOL-TVK2.md`, now implemented:
  - A-9: T5 limits line.
  - A-10: T9 `channel_settle`.
  - A-12: T8 infer-v1 verifier.
  - O-1: T7 eligibility.
  - O-1a: T4 `validator_keys` vote consent only while the vote policy is
    live.
  - A-13: `vote_consent = []` while the vote policy is not live.
- A-1…A-8 and A-11 match the main client's readings and are to be recorded
  as errata in `DECISIONS.md`.

**A-1. Does T4 `rotate` replace all TVK/1 rotate rules?**

- T4 says: "Any live new policy is allowed. Prohibited while the sender is a
  party to an open channel."
- TVK/1 §4 and E-04 also restricted the allowed transitions (no dual→single,
  no dual→dual) and prohibited rotation by active or bonded validators and
  during a pending exit.
- **Verifier:** the T4 bullet replaces the TVK/1 rotate bullet entirely. Only
  the open-channel prohibition and liveness are checked. This seems intended:
  validators now vote with `vkeys`, not the account policy.
- **Fixture data:** the full fixture's only rotate (`[3]` → `[2,3]`) is
  allowed under both readings.

**A-2. Which `sunset` set selects the signing policy of a QC?**

- T6 does not say whether the sunset set comes from state h−1 or from the
  state after block h (which may itself contain a `sunset` tx).
- **Verifier:** uses the prior state (h−1), consistent with "all votes use the
  set committed at the previous height".
- **Fixture data:** confirmed by the sunset fixture. Block 16 sunsets suite 5
  and is still certified with ML-DSA-87 votes. SLH-DSA QCs start at h=17.
- **Suggest** stating this explicitly in T6.

**A-3. Which `sunset` set applies to `evidence`?**

- T4 says lattice-forged votes "are not evidence once their suite is sunset".
- **Verifier:** the vote policy is selected with the sunset set *current at
  evidence execution*, applied to the historical validator record of state
  h_old−1 (E-09). Votes that were legitimately ML-DSA-signed before the sunset
  therefore stop being admissible evidence after it, since the witness shape
  no longer matches the anchor policy.
- This matches the parenthetical, but it means a real equivocation signed
  before a sunset can no longer be punished after it.

**A-4. What counts as an "open channel" for `rotate`?**

- **Verifier:** any channel record still in state, including channels that
  are closing (`close_deadline != 0`) but not yet settled.

**A-5. Is a sunset applied within the block?**

- A `sunset` tx takes effect immediately for the transactions after it in
  txid order in the same block. This follows from "appends the suite to
  `sunset`" being a state mutation.
- Membership liveness (T7) at an epoch boundary also uses the post-transaction
  sunset set.
- The QC of that block uses the prior set (A-2).
- **Not exercised by the fixtures:** no fixture block contains a sunset
  followed by an affected transaction.

**A-6. Is the recovery policy checked for hash-only suites?**

- `register` and `set_recovery` accept any `none` or 256-hex commitment. Its
  preimage cannot be checked at that time.
- **Verifier:** enforces "rpolicy contains only hash-family suites" when the
  policy is revealed (`set_recovery` extra, `recover` args).
- A commitment to a lattice policy can thus be stored but never used.
- **Suggest** saying where the check applies.

**A-7. sat-v1 bit numbering.**

- "bit ((k−1) mod 8)" is read as the bit with value 2^((k−1) mod 8), LSB
  first. "Unused high bits" are then the top bits of the last byte.
- **Fixture data:** confirmed. The MSB-first reading rejects the full
  fixture's claim at h=27. A worked example in the spec would still help.

**A-8. The check value of an infer-v1 claim.**

- "first 16 hex chars of H([…]) as an integer" is read as base 16
  (`int(x[:16], 16) % 1000000`).
- **Fixture data:** not discriminated, because `check_ppm` is only 0 or 10^6
  (see §1).

**A-9. Transaction size limit text. RESOLVED.**

- The T5 limits line now reads "each encoded T <= 524288 (`sunset` <=
  8388608, T4)".
- **Verifier:** 8,388,608 for `sunset`, 524,288 for every other type, and
  E(B) ≤ 33,554,432 for the whole block (E-16).

**A-10. `channel_reveal` / `channel_settle` timing. RESOLVED.**

- T9 `channel_settle` now additionally requires time > expiry of every lock
  that is not yet revealed. A receiver can always reveal until its lock
  expires, and settle cannot race a reveal.
- **Verifier:** implements this (`channel_settle: unrevealed lock … has not
  expired`).
- A reveal is still allowed after `close_deadline`, up to the lock's expiry,
  as long as the channel is not yet settled.
- Hashes in `revealed` persist when a challenge replaces the lock set.

**A-11. Bootstrap match rules for jobs.**

- **Verifier:** keeps E-03 (`match ≤ reward`, `≤ pool`, `≤ 10000000` in
  bootstrap, `0` in stake mode).
- **Debit timing:** the pool is debited `match` at `job_open`, and `match` is
  returned to the pool on `job_verify fail` and on `job_refund`.
- The infer-v1 `verify_fee` is debited from the sponsor at `job_open`
  together with `reward`.

**A-12. infer-v1 verifier identity. RESOLVED.**

- T8 now requires the verifier to differ from both the worker and the
  sponsor.
- **Verifier:** implements this.

## 3. Protocol design observations (consistent with the text, worth a ruling)

**O-1. A suite-5 sunset froze the validator set. RESOLVED.**

- T7 eligibility now requires the account policy and the **anchor** policy to
  be live. A sunset vote policy no longer disqualifies; such validators sign
  with their anchor keys (T6).
- **Verifier:** implements this.

**O-1a. No new validator keys after a suite-5 sunset. RESOLVED.**

- T4 `validator_keys` now checks the vote consent only while the vote policy
  is live. After a suite-5 sunset only the anchor consent must verify, so new
  accounts can still declare keys and later qualify under T7.
- **Verifier:** implements this. Liveness is evaluated with the sunset set
  current at execution (A-5).

**A-13. What may the unchecked `vote_consent` contain? RESOLVED.**

- T4 now says that while the vote policy is not live, `vote_consent` MUST be
  `[]`. This removes the malleability of an unchecked `extra[0]`.
- **Verifier:** enforces it. Any non-empty `extra[0]` in that case is rejected
  (`tx_schema`).

**O-2. A stalled set keeps slashed weights (TVK/1 observation, unchanged).**

- The full fixture stalls at h=20, 40 and 60 with 0 candidates and keeps the
  bootstrap set, before transitioning at h=80.

**O-3. Evidence across a sunset** (see A-3): equivocations signed with a
since-sunset vote suite are unpunishable.

**O-4. The fixtures cannot prove consensus ran.** A verifier can only
establish that each QC is a valid quorum certificate.

## 4. TVK/1 (historical)

- The TVK/1 verifier and its findings (N-1…N-5, now E-15…E-19 in
  `DECISIONS.md`, and O-1/O-2) are in version control history.
- `pqn_verify.py` now accepts only TVK/2 (genesis version `"2"`).
