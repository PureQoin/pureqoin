# Disagreements and open interpretations (independent verifier)

Scope: `fixtures/chain-sample` (117 blocks), replayed by `pqn_verify.py`. The
verifier was written only from `docs/PROTOCOL.md` 1.0.0-rc1, `DECISIONS.md`
(E-01…E-14) and `docs/INTEROP.md`.

## 1. Fixture vs. specification: no disagreement found

Every block verifies:

- header commitments
- issuance and proposer schedule
- every tx rule
- 746 SLH-DSA signatures: 702 QC, 32 tx, 2 rotate consent, 6 channel joint
  witnesses, 4 evidence votes
- weighted QC quorum
- the supply invariant after each block.

The recomputed root after every block equals the header's `new_root`. The tip
root, supply (23,400,000,000 atoms) and tip block ID equal `MANIFEST.json`.
Every informative `states/NNNNNNNN.tvk` (0…117) is byte-identical to the state
the verifier recomputed. Those files were compared only after recomputation and
never used as input.

**The agreement is meaningful.** The fixture does distinguish between
readings. Re-running with deliberately altered interpretations makes the
replay fail at the expected height:

| Alternative reading | Result |
|---|---|
| E-02: offence keyed by vote-pair ID instead of offender ID | rejected, h=22 `new_root` |
| E-13: re-weight a stalled set from current bonds | rejected, h=40 `new_root` |
| Slash not credited (no `floor(bond/2)` to pool) | rejected, h=22 `new_root` |
| `unbond` exit_height = h+2001 | rejected, h=23 `new_root` |
| No stake transition at h=20 | rejected, h=20 `new_root` |

So the primary implementation provably uses E-02 (offender ID), E-13 (prior
weights kept), the slash to pool, h+2000, and the §7 transition, exactly as
documented.

**Not exercised by the fixture**, so agreement on these paths is unverified by
data:

- exit release (the only exit matures at 2023)
- refund close (seq 0)
- single→single rotation
- registration and job limits
- `match` at the pool boundary
- every invalid-transaction path.

## 2. Specification ambiguities not covered by DECISIONS.md

These are proposed errata candidates. Each one records the choice the verifier
makes. None of them is triggered by the fixture.

**N-1. Can a QC contain votes beyond a valid quorum that are invalid?**

- §6: "Quorum Q(S) iff 3*sum(unique valid voting weights)>2*sum(active weights)" and "QC = sorted list of precommit votes all same h,r,target not nil satisfying Q".
- E-10 says any sorted, unique set meeting Q is valid. It does not say whether
  a QC may also carry a vote with a bad signature, a vote from a non-member, or
  a malformed witness, as long as the valid subset still meets Q. Read
  literally, Q counts only valid weight, so such a QC "satisfies Q".
- **Verifier:** rejects the whole QC if any member vote is malformed, from a
  non-member, or has an invalid signature.
- **Suggested erratum:** every vote in a QC MUST be a valid precommit from a
  distinct member of the active set.
- Without this rule, two clients can disagree on accepting a commit, and
  exported QCs can carry junk.

**N-2. Which bytes does the 33,554,432-byte block limit measure?**

- §5: "Block bytes <= 33554432".
- It is unclear whether this means E(B) or the commit `E([B,QC])`. The wire
  frame limit is 67,108,864.
- **Verifier:** applies the limit to E(B).

**N-3. Evidence arguments.**

- §4 does not constrain the order of `vote1` and `vote2`. The pair ID uses
  min/max, which suggests both orders are valid.
- It does not say whether a target must be a real block ID or may be `nil`.
- **Verifier:** accepts either order, and any 256-hex target or `nil`, as long
  as the two targets differ.
- The fixture's evidence at h=22 uses the synthetic targets `aaaa…a` and
  `bbbb…b`. Both clients accept these. This is valid equivocation evidence,
  since both votes carry genuine signatures.
- **Verifier:** also requires the offender to be a member of the historical set
  (E-09), which is implied by "valid under historical active policy".

**N-4. Key reuse at registration.**

- §3 requires "keys unique across genesis identities" only for genesis.
- Nothing forbids `register` or `rotate` from reusing a public key that another
  account (or a validator) already uses.
- **Verifier:** does not enforce uniqueness after genesis.

**N-5. Where do the test vectors live?**

- §1 says "this file and its embedded test vectors control".
- `docs/PROTOCOL.md` (the hashed normative text, SHA-256 `e576ee91…4034`)
  contains no test vectors. They appear only in `docs/MASTER-PROMPT.md`
  ("Compact self-contained checks"), *after* the `END EXACT PROTOCOL` marker,
  so they are outside the hashed text.
- The verifier passes all of them.
- **Suggested fix:** move the vectors into the normative file, or say in §1
  where they are.

## 3. Protocol design observations (consistent with spec + errata, worth a ruling)

**O-1. Stalled membership locks a slashed validator's weight and an unbonding
validator's exit.**

From h=40 to the tip, the active set is:

| Validator | Weight | Actual bond / status |
|---|---|---|
| `18a9…` | 1e8 | 1e8 |
| `500d…` | 1e8 | 1e8 |
| `8910…` | 1e8 | 5e7 (slashed at h=22) |
| `eb57…` | 1e8 | exit pending, exit_height 2023 |

- There are only 2 eligible candidates, so every boundary stalls. Under E-13
  the slashed validator keeps full voting weight indefinitely. Total voting
  weight (4e8) exceeds the stake actually bonded by the set (3.5e8).
- §4 ("release only when … not in active set … If set cannot safely transition,
  release waits") means `eb57…` can never withdraw unless two new validators
  bond at least 1 PQN each.
- This follows the text, but a slashing that never reduces voting weight
  weakens §4's intent ("active weight unchanged until boundary" assumes the
  boundary eventually applies it).

**O-2. The fixture cannot prove consensus ran.**

- The fixture's MANIFEST states its QCs "were not produced by distributed
  voting".
- A verifier can establish only that each QC is a valid quorum certificate. It
  cannot establish that Tendermint rounds took place.
