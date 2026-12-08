# Joining the PureQoin public testnet

**Test coins only.** Test PQN has no value, cannot be bought or sold, and the
network may be reset at any time. There is no mainnet and no token sale.

| | |
|---|---|
| Explorer and API | `https://testnet.pureqoin.com` (API under `/v1/…`) |
| Faucet | `https://faucet.pureqoin.com` |
| Genesis | `https://testnet.pureqoin.com/v1/genesis`; check its sha256 against the one published on pureqoin.com |
| Peers | listed on pureqoin.com (host:26600) |

## 1. Use a wallet (no node needed)

Build the wallet (needs Rust and OpenSSL ≥ 3.5: macOS `brew install openssl@3`,
Debian 13 / Ubuntu 25.10+ `apt install libssl-dev`):

```bash
git clone https://github.com/PureQoin/pureqoin.git && cd pureqoin
cargo build --release -p pqn-wallet --features tls   # tls: HTTPS to the public API
export PATH="$PWD/target/release:$PATH"
export PQN_NODE=https://testnet.pureqoin.com          # or http://127.0.0.1:27600 for your own node
```

Without `--features tls` the wallet links no TLS stack and only talks to a
node on your own machine (section 2).

```bash
pqn keygen --out wallet --recovery-out recovery-OFFLINE
#   account key: ML-DSA-44 (post-quantum); recovery key: hash-based SLH-DSA.
#   Move recovery-OFFLINE to offline storage; it can replace a lost or broken account key.
pqn --wallet wallet register --wait      # free; makes your account exist on chain
pqn --wallet wallet address              # paste this into the faucet
pqn --wallet wallet balance
pqn --wallet wallet send --to <tvkt:address> --amount 0.1PQN --wait
pqn tx status <txid>                     # pending → final (quorum certificate) → anchored (hash-based)
```

The faucet gives 0.5 test PQN per account and per IP every 24 hours.

## 2. Run a full node (Docker, any 64-bit Linux, ARM or x86)

```bash
git clone https://github.com/PureQoin/pureqoin.git && cd pureqoin
docker build -t pureqoin .
mkdir -p ~/pqn && curl -fsS https://testnet.pureqoin.com/v1/genesis -o ~/pqn/genesis.json
sha256sum ~/pqn/genesis.json             # must match the hash on pureqoin.com
sudo chown 10001 ~/pqn
docker run -d --name pqn-node --restart unless-stopped --network host -v ~/pqn:/data pureqoin \
  --genesis /data/genesis.json --data /data/chain \
  --listen 0.0.0.0:26600 --http 127.0.0.1:27600 \
  --peer <peer1>:26600 --peer <peer2>:26600
curl -s http://127.0.0.1:27600/v1/health
```

A full node replays the chain from genesis and checks every block, quorum
certificate and anchor certificate itself; it trusts no server. Disk use is
about 0.1 GB per day while the network is idle. The API stays on localhost.

Verify everything independently at any time:

```bash
pqn --node http://127.0.0.1:27600 export --out chain-export --genesis ~/pqn/genesis.json
pqn verify chain-export                                       # Rust verifier
python3 -I verifier/pqn_verify.py chain-export                # independent Python verifier
```

## 3. Become a validator (by invitation)

Validators are chosen at each epoch (every 20 blocks) by bond size, up to 32.
Faucet coins alone are below the 1 PQN minimum bond; to join, ask the
operators for an invitation and stake. The key lives in the node's data
directory, so run the wallet from the same image, then restart the node with
`--key /data/key` added:

```bash
alias pqnd='docker run --rm --network host -v ~/pqn:/data --entrypoint pqn pureqoin --wallet /data/key'
pqnd keygen --out /data/key
pqnd register --wait
pqnd address                     # send this to the operators; they send stake
pqnd validator-keys --wait       # adds vote key ML-DSA-87 and anchor keys SLH-DSA (two hash families)
pqnd bond --amount <x>PQN --wait
```

`validator-keys` writes the new keys into the same key file before submitting.
Your node loads them by itself when the next epoch (every 20 blocks) admits
you to the active set; check its log for "validator keys reloaded".
Keep your node online: the protocol does not yet penalize offline validators
(DECISIONS.md, O-1), but every missed turn slows the network for everyone.
Signing two conflicting votes is slashable and is detected automatically.

## Report problems

Open an issue at https://github.com/PureQoin/pureqoin/issues. Security issues:
see SECURITY.md.
