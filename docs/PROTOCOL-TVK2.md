# PureQoin Protocol TVK/2 — normative candidate

Version 2.0.0-rc1 | 8 December 2026 | Independent implementation contract | Test networks only

TVK/2 is a new protocol version with its own network identity. It is defined as **TVK/1
(`docs/PROTOCOL.md`, 1.0.0-rc1) with the replacements below**. Every TVK/1 rule not
replaced here applies unchanged, including its MUST/SHOULD language, the encoding rules of
section 1, and the rule that ambiguities are reported as errata instead of being guessed.
TVK/1 and TVK/2 objects are never valid on each other's networks. No mainnet, real value or
token sale is authorized; genesis labels still begin `test-`.

Notation as in TVK/1: E canonical bytes, H(x) = SHA-512 ‖ SHA3-512 hex (256 chars),
integers are canonical decimal strings, "time" values are milliseconds since the Unix epoch.
Inside transaction and block execution, *h* is the height and *time* the header time of the
block being executed.

## T1. Identity and domain separation (replaces the `TVK1` literal)

D(tag,chain,obj) = E(["TVK2",tag,chain,obj]). Every wire frame is ["TVK2",chain,kind,payload].
The version string in genesis, unsigned transactions and block headers is `"2"`. Chain ID =
H(["genesis",genesis]) as before. The address format stays
`tvkt:<chain>:<id>:<checksum>` (the chain ID differs, so addresses do not collide).

## T2. Cryptographic registry (replaces TVK/1 section 2 registry and policy rules)

| suite | algorithm | family | pk bytes | sig bytes |
|---:|---|---|---:|---:|
| 1 | FIPS 205 pure SLH-DSA-SHA2-256f | hash (H) | 64 | 49856 |
| 2 | FIPS 205 pure SLH-DSA-SHAKE-256s | hash (H) | 64 | 29792 |
| 3 | FIPS 204 pure ML-DSA-44 | lattice (L) | 1312 | 2420 |
| 4 | FIPS 204 pure ML-DSA-65 | lattice (L) | 1952 | 3309 |
| 5 | FIPS 204 pure ML-DSA-87 | lattice (L) | 2592 | 4627 |

All suites: pure (not pre-hash) interface, empty context string, raw public keys and raw
signatures as lowercase hex of exactly the listed lengths. Hedged or deterministic signing
are both valid. Implement with an independently reviewed library (OpenSSL 3.5+, CIRCL or
equivalent) and test against NIST ACVP vectors; never implement a primitive from scratch.

**Policy** = [[suite,pk],...], 1 or 2 entries, sorted by numeric suite, unique suites, keys of
the exact length. A 2-entry policy MUST NOT contain two lattice suites. All entries must
sign (AND). **Witness** = [[suite,sig],...] matching the policy's suites exactly.

**Sunset.** State holds `sunset`, a sorted list of suites declared unsafe (T6). A policy is
*live* iff at least one of its suites is not in `sunset`. `Verify(policy,tag,obj,witness)`
fails if the policy is not live; otherwise it requires every signature as above. A policy
that still has one non-sunset suite remains spendable: the surviving suite carries its
security, and the sunset suite's signature is still required.

**Recovery commitment.** recovery = `none` or H(["recovery",rpolicy]) where rpolicy is a
policy containing only hash-family suites (1 and/or 2). The recovery policy itself is not
stored; it is revealed when used.

## T3. Genesis and state (replaces TVK/1 section 3 layouts)

Genesis = ["2",network_label,genesis_time,params,validators].
* network_label as TVK/1 (begins `test-`). genesis_time = time (informative origin of the
  issuance clock; it is part of the chain ID).
* params = [anchor_ms,dispute_ms,verify_ms]; anchor_ms in 10000..3600000,
  dispute_ms in 10000..86400000, verify_ms in 10000..86400000. Recommended 300000, 600000, 600000.
* validators = exactly four entries sorted by ID: [account_id,vote_policy,anchor_policy].
  vote_policy = [["5",pk]] (ML-DSA-87). anchor_policy = [["1",pk],["2",pk]] (both SLH-DSA).
  All keys unique across the genesis. Each genesis account is created with policy =
  anchor_policy, recovery `none`, vkeys = [vote_policy,anchor_policy], zero balances; weight 1.

Account = [id,liquid,bond,nonce,policy_version,policy,exit_height,recovery,vkeys] where vkeys
is [] or [vote_policy,anchor_policy] (same shape rules as genesis validators).

Validator = [id,weight,vote_policy,anchor_policy].

State = [height,time,supply,pool,accounts,jobs,channels,validators,mode,evidence,sunset,anchor].
* time: header time of the block at `height` (genesis_time at height 0).
* sunset: sorted unique suite strings.
* anchor = [last_height,last_id,pending_height,pending_id]: the last certified anchor
  (`0` and the genesis block ID initially) and the pending anchor target (`0`,`none` if none).

Supply = sum(liquid+bond) + pool + sum(job escrow, T8) + sum(channel deposits). State root
H(["state",state]). Genesis block ID H(["genesis-block",chain]) as TVK/1.

## T4. Transactions (replaces TVK/1 section 4 where stated)

U = ["2",type,sender,nonce,expiry,policy_version,fee,args]; T = [U,witness,extra]; txid,
nonce, expiry (height-based, h <= expiry <= h+1000), policy_version and fee (1000; register
0) rules as TVK/1. One transaction per sender per block. Unless stated, the witness is
verified against the sender's current account policy with tag `tx`, and extra = [].

* `register` args=[policy,recovery]; witness under `policy`. Creates the account with vkeys=[].
  Max 64 registrations per block.
* `pay` as TVK/1.
* `rotate` args=[new_policy]; extra = witness of new_policy over U with tag `consent`. Any
  live new policy is allowed. Prohibited while the sender is a party to an open channel.
  Increments policy_version.
* `set_recovery` args=[recovery]. If the account's current recovery is `none`, extra=[].
  Otherwise extra=[rpolicy,rwitness]: H(["recovery",rpolicy]) must equal the current
  commitment and rwitness must verify under rpolicy over U with tag `recovery`.
* `recover` args=[rpolicy,new_policy]. The witness is verified against **rpolicy** (not the
  account policy) with tag `tx`; H(["recovery",rpolicy]) must equal the account's commitment;
  extra = witness of new_policy over U with tag `consent`. Sets policy=new_policy and
  increments policy_version. The commitment is unchanged. Allowed at any time (lost key or
  sunset); allowed with open channels (channel policies stay pinned).
* `validator_keys` args=[vote_policy,anchor_policy] (shapes as T3); extra =
  [vote_consent,anchor_consent], each a witness of that policy over U with tag `consent`;
  the vote consent is checked only while the vote policy is live; while it is not live,
  vote_consent MUST be `[]` (no unchecked, malleable bytes). After a sunset of suite 5 new
  validators can still declare keys and sign with their anchor keys (T6/T7).
  Prohibited while the sender is active, bonded or has an exit pending.
* `bond` requires vkeys != [] (replaces TVK/1's dual-policy requirement); otherwise as TVK/1.
* `unbond` as TVK/1.
* `evidence` as TVK/1, except votes are verified against the historical validator's vote
  policy as selected in T6 (sunset rules apply, so lattice-forged votes are not evidence once
  their suite is sunset).
* `sunset` args=[suite,cert]: cert = list sorted by validator ID, unique, of
  [validator_id,witness], each witness under that validator's anchor_policy over
  D("sunset",chain,[suite]). Signers are members of the current validator set and their
  weights satisfy Q (TVK/1 section 6). The suite must not already be sunset, and after adding
  it, suites 1 and 2 must not both be sunset. Appends the suite to `sunset`. A `sunset`
  transaction may be up to 8388608 encoded bytes (its certificate holds up to 32 dual
  SLH-DSA signatures); every other transaction keeps the 524288-byte limit.
* Job and channel transactions: T8 and T9.

## T5. Blocks, time and emission (replaces TVK/1 section 5)

B = [header,txs,anchor_cert]. header =
["2",height,time,parent,old_root,new_root,tx_root,set_root,proposer,issuance,anchor_root]
with anchor_root = H(["anchor",anchor_cert]). block_id = H(["block",B]).
Limits: encoded block <= 33554432 bytes, <= 4096 transactions, each encoded T <= 524288
(`sunset` <= 8388608, T4).

**Time.** header.time MUST be > prior.time. There is no upper validity bound (a network
that stalled for an hour resumes), but issuance is capped (below). Honest proposers use
max(prior.time+1, local clock). Honest validators prevote nil on a *fresh* round proposal
whose block time exceeds their local clock by more than 2000 ms (a voting rule, not a
validity rule, so replay never depends on a clock).

**Execution order** for block h: check header fields as TVK/1 (height, parent, old_root,
tx_root, set_root, proposer = validators[(h-1) mod N].id) plus time; apply transactions in
txid order; credit fees to the header proposer; at h multiple of 20 run membership update
then exit release (T7); run job time rules (T8); process anchor_cert and anchor point (below);
mint; set state.height=h, state.time=header.time; check issuance and new_root.

**Issuance by time.** Δ = min(header.time − prior.time, 60000). era =
floor((prior.time − genesis_time) / 31536000000) (0 if prior.time < genesis_time).
rate = max(5000, 100000 >> min(era,63)) atoms per ms (1 PQN per second, halving yearly, tail
0.05 PQN per second). R = Δ × rate; floor(4R/5) to the header proposer, the rest to the
pool; header.issuance = R. Same schedule as TVK/1's nominal 2 PQN per 2-second block, but
clocked by consensus time instead of block count.

**Anchors.** anchor_cert = [] or [target_height,target_id,sigs]; sigs sorted by validator ID,
unique, each [validator_id,witness] with the witness under that validator's anchor_policy
over D("anchor",chain,[target_height,target_id]). A non-empty cert is valid iff target equals
the pending target in prior state, signers belong to prior.validators and satisfy Q. Effect:
last := target, pending := (`0`,`none`). Then, **anchor point**: if h >= 2 and
floor(header.time / anchor_ms) > floor(prior.time / anchor_ms), set pending :=
(h−1, header.parent). (The target is the last block of the previous window; its ID is known.)
A target that is never certified is replaced by the next one; anchors are not needed for
liveness. Validators SHOULD sign every pending target with their anchor keys and gossip it
as `anchor_sig` (T10); proposers SHOULD include a certificate as soon as they hold Q.

**Two finality levels.** *Final*: a QC of vote signatures (lattice). *Anchored*: at or below
`last` (hash-based). Receipts and APIs MUST label which level they report.

## T6. Consensus (replaces signature rules in TVK/1 section 6)

Proposals and votes keep their TVK/1 shapes and tags. A validator's **signing policy** for
proposals, votes and QCs is its vote_policy if live, otherwise its anchor_policy. Pacing
(non-normative, replaces the 2 s rule): a node enters round 0 of the next height when at
least 500 ms have passed since its local commit and its mempool holds a valid transaction,
or when 30 s have passed (heartbeat). Timeouts as TVK/1.

## T7. Stake transition (replaces eligibility in TVK/1 section 7)

Candidates: bond >= 100000000, vkeys != [], exit_height = 0, account policy live and the
anchor policy live (the vote policy may be sunset: such validators sign with their anchor
keys per T6, so a vote-suite sunset does not freeze the validator set). Validator records copy vote_policy and anchor_policy from vkeys. All
other TVK/1 section 7 rules apply (cap 32, >= 4 candidates, 3·max < total, epoch 20).

## T8. Useful work (replaces TVK/1 section 8 transactions)

Deadlines are times. Job = [id,sponsor,worker,deadline,reward,match,task,status,data] with
status `open`, `accepted`, `claimed` or `verifying`; data = [] or job-specific (below).
Escrow of a job = reward + match + verify_fee + (collateral if status != `open`), where
verify_fee and collateral are 0 for non-inference tasks.

`job_open` args=[worker,deadline,reward,match,task]: worker exists and differs from sponsor;
time < deadline <= time + 86400000; reward > 0; match rules as TVK/1
(bootstrap only, <= 10000000, 0 in stake mode). Debits sponsor reward (+ verify_fee), pool match.
Task is one of:
* ["sum-v1",rows]: rows and result as TVK/1.
* ["sat-v1",nvars,clauses]: nvars 1..100000; clauses 1..200000 entries, each a list of 1..32
  literals; literal = "k" or "-k" with k canonical, 1 <= k <= nvars; total literals <= 262144.
  Result = assignment: lowercase hex of ceil(nvars/8) bytes; variable k is true iff bit
  ((k−1) mod 8) of byte floor((k−1)/8) is 1; unused high bits MUST be 0. Valid iff every
  clause contains a satisfied literal ("k" true or "-k" false). The chain checks this directly.
* ["infer-v1",model,prompt,max_tokens,verifier,check_ppm,collateral,verify_fee]: model =
  256-hex identifier of a model bundle (weights, tokenizer, runtime rules; T8.1); prompt =
  1..4096 token IDs (integers < 4294967296); max_tokens 1..1024; verifier an existing
  account distinct from both the worker and the sponsor (a sponsor judging its own job
  could fail honest work to keep the collateral); check_ppm 0..1000000; collateral,
  verify_fee integers.

`job_accept` args=[jobid] (infer-v1 only): worker only, status `open`, time <= deadline;
debit worker collateral; status `accepted`.

`job_claim` args=[jobid,result]: worker only, time <= deadline.
* sum-v1 / sat-v1: status `open`; result must be correct; credit worker reward+match; delete.
* infer-v1: status `accepted`; result = 1..max_tokens token IDs; set status `claimed`,
  data = [result,claim_height] where claim_height = h.

**Job time rules** (each block, after transactions, in job ID order):
* `claimed` with claim_height = h−1: seed = header.parent (the claim block's ID);
  check = first 16 hex chars of H(["check",seed,jobid]) as an integer, mod 1000000.
  If check >= check_ppm: pay the worker reward+match+collateral, refund verify_fee to the
  sponsor, delete. Otherwise status `verifying`, data = [result,claim_height,header.time + verify_ms].
* `verifying` with header.time > verify deadline: pay the worker reward+match+collateral,
  refund verify_fee to the sponsor, delete (an absent verifier cannot hurt the worker).

`job_verify` args=[jobid,verdict] with verdict `pass` or `fail`: verifier only, status
`verifying`, time <= verify deadline. pass: worker gets reward+match+collateral. fail: sponsor
gets reward+collateral, match returns to pool. Either way the verifier gets verify_fee; delete.

`job_refund` args=[jobid]: sponsor only, status `open` or `accepted`, time > deadline.
Sponsor gets reward + verify_fee (+ collateral if accepted: undelivered work forfeits it);
match returns to the pool; delete.

### T8.1 Inference verification (normative for verifiers, not for consensus)

A model bundle pins weights, tokenizer and a decoding rule: greedy (argmax) decoding from the
prompt, stopping at max_tokens or after emitting the bundle's end token. A verifier recomputes
the logits for every output position by one teacher-forced pass over prompt+output and
returns `fail` iff (a) some output token's logit is below that position's maximum logit by
more than 0.01, or (b) the output stops before max_tokens without ending in the end token, or
(c) a token after the end token is present. This is probabilistic, economically enforced
verification (sampling rate check_ppm, collateral), not a cryptographic proof of computation;
receipts MUST say so. Inputs are public: no confidential prompts.

## T9. Channels with hash locks (replaces TVK/1 section 9 objects)

Channel = [id,a,b,deposit,policy_a,policy_b,seq,balance_a,balance_b,close_deadline,locks,revealed].
Channel state C = [id,seq,balance_a,balance_b,locks]; locks = list sorted by hash, unique, at
most 64, of [hash,dir,amount,expiry]: hash 256-hex, dir `ab` or `ba`, amount > 0, expiry a
time. balance_a + balance_b + sum(amounts) = deposit. revealed = sorted unique hashes.
The preimage of a hash is a 64-hex string p with H(["preimage",p]) = hash (hash-based, so
post-quantum). Joint witnesses as TVK/1 over D("channel",chain,C).

* `channel_open` as TVK/1; locks=[], revealed=[], close_deadline=0.
* `channel_close` / `channel_challenge` as TVK/1 with the new C, replacing balances, seq and
  locks; the dispute deadline is close_deadline = time + dispute_ms (not extended by challenges;
  a challenge requires time <= close_deadline). Initial refund close: C=[id,"0",deposit,"0",[]], W=[], A only.
* `channel_reveal` args=[id,preimage]: any account; the channel is closing
  (close_deadline != 0); some lock in the channel has hash H(["preimage",preimage]),
  not yet revealed, and time <= that lock's expiry. Adds the hash to revealed.
* `channel_settle` args=[id]: a party, close_deadline != 0, time > close_deadline, and
  time > expiry of every lock not yet revealed (so a receiver can always reveal until its
  lock expires; settle cannot race a reveal). Each lock
  pays its amount to the receiver (B for `ab`, A for `ba`) if its hash is in revealed,
  otherwise back to the sender side. Then balances are credited and the channel deleted.

Multi-hop payments (A→hub→B) chain two locks on the same hash with decreasing expiries.
Routing is wallet policy, not consensus. Receipts are conditional until settled.

## T10. Network and API (additions to TVK/1 section 10)

New frame kind `anchor_sig` payload [target_height,target_id,validator_id,witness].
`/v1/status` adds `time`, `anchored_height` and `sunset`. Transaction status responses
report `final` or `anchored` (T5). All other TVK/1 section 10 rules apply.

## T11. Acceptance tests (in addition to the TVK/1 list where still applicable)

Time-based issuance from zero supply; ML-DSA everyday payments; anchor certified and
reported; recovery commitment; `recover` after key loss; sunset drill (suite 3 sunset by
anchor-key quorum; everyday accounts rejected, then recovered with SLH-DSA; dual accounts and
consensus continue); validators fall back to anchor keys after suite 5 sunset; sat-v1 job with
wrong assignment rejected; infer-v1 job with honest worker paid and cheating worker failed
and collateral lost; multi-hop hash-lock payment settled on-chain with a reveal; stake
transition with vkeys; all TVK/1 fault cases with the new signatures. Benchmarks as TVK/1
section 11, with offered rates extended to 250, 500 and 1000 TPS, storage per day and
bytes per transaction reported, and node data wiped between runs.

## T12. Security notes (normative caveats)

Between anchors, *final* rests on ML-DSA; a sudden lattice break could allow conflicting
blocks above the last anchor, so large payments SHOULD wait for *anchored*. Funds spent by an
attacker before a sunset activates are not recoverable. Who may trigger a sunset (here: an
anchor-key quorum of validators) is a governance question requiring independent review.
Job check seeds can be biased by the claim block's proposer. Inference verification is
statistical. Nothing in TVK/2 is audited.
