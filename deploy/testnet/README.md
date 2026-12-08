# Public testnet runbook (zero-cost setup)

A public PureQoin **test** network: 4 founding validators, a public explorer and
read API, and a faucet. Test PQN has no value; the network can be reset at any
time. There is no mainnet, token sale or exchange listing.

| Piece | Runs on | Monthly cost |
|---|---|---|
| 4 validators | Oracle Cloud *Always Free* ARM: 4 VMs × 1 OCPU / 6 GB / 50 GB | €0 |
| Explorer + read API (`testnet.pureqoin.com`) | validator 1, behind Cloudflare Tunnel | €0 |
| Faucet (`faucet.pureqoin.com`) | validator 1, behind Cloudflare Tunnel | €0 |
| TLS, DNS, DDoS protection, rate limit | Cloudflare free plan | €0 |
| Uptime alerts | UptimeRobot (or similar) free plan | €0 |

Fallback if Oracle has no free ARM capacity: 4 × Hetzner CAX11 (about €4–5 each);
everything below is the same.

Expected load: an idle TVK/2 node writes about 0.1 GB/day, so 50 GB lasts years.
One OCPU is enough for consensus (ML-DSA signatures); useful-work jobs run on
whoever chooses to be a worker, not on validators.

---

## 0. Accounts (you, once)

1. **Oracle Cloud**: sign up at cloud.oracle.com (a card is needed for identity
   checks; Always Free resources are not charged). Choose a home region with
   Ampere A1 capacity (Frankfurt, Amsterdam, Stockholm and Marseille are good
   choices for Europe).
2. **Upgrade to Pay As You Go** (Billing → Upgrade). Always Free shapes stay
   free, and Oracle no longer reclaims "idle" free VMs, which a quiet testnet
   otherwise is.
3. **Budget alert**: Billing → Budgets → create a budget of 1 (EUR/USD) with an
   alert at 100 %. Any accidental paid resource then emails you at once.

## 1. Create the 4 servers

**Faster:** with the `oci` CLI configured (`brew install oci-cli && oci setup config`, then
upload the API public key under My profile → API keys), run
`bash deploy/testnet/oci-provision.sh` on your computer. It creates the network, opens TCP
26600 and keeps retrying the four free ARM servers every 2 minutes while the region reports
"Out of host capacity" (common, especially in single-AD regions). Or by hand:


For each of `pqn-v1` … `pqn-v4` (Compute → Instances → Create):

* Image: **Ubuntu 24.04** (or newer), Shape: **VM.Standard.A1.Flex, 1 OCPU, 6 GB**
* Boot volume: 50 GB (4 × 50 GB = the 200 GB free allowance)
* Add your SSH public key; public IPv4: yes
* If you get "Out of capacity", try another availability domain or retry later.

Then open the peer port in Oracle's network firewall, once for the VCN:
Networking → Virtual Cloud Networks → your VCN → Security Lists → Default →
**Add Ingress Rule**: source `0.0.0.0/0`, TCP, destination port **26600**.
Open nothing else (SSH 22 is already open; API and faucet stay private).

Write the four public IPs into `peers.txt` (see `peers.txt.example`).

## 2. Install (on each server)

```bash
ssh ubuntu@<ip>
git clone https://github.com/PureQoin/pureqoin.git && cd pureqoin/deploy/testnet
sudo bash setup-server.sh               # Docker, host firewall, builds the image (~15–25 min on 1 OCPU)
echo "SELF_ADDR=<this ip>:26600" | sudo tee -a /srv/pureqoin/testnet.env
sudo bash validator-key.sh              # creates the validator key; the secret stays here
```

Copy each `identity.pub` to your computer:
`scp ubuntu@<ip>:/srv/pureqoin/key/identity.pub v1.pub` (… v4.pub).
If `scp` is refused, `sudo cat /srv/pureqoin/key/identity.pub` on the server
and paste it into `vN.pub` (it is public).

## 3. Genesis (on your computer, once)

```bash
cd pureqoin && cargo build --release -p pqn-wallet     # or use the Docker image
bash deploy/testnet/make-genesis.sh v1.pub v2.pub v3.pub v4.pub test-pureqoin-1
```

It prints the chain ID and the genesis **sha256**. Publish that hash on
pureqoin.com: it is how anyone checks they joined the right network. Copy
`genesis.json` and `peers.txt` to all four servers:

```bash
scp genesis.json peers.txt ubuntu@<ip>:
ssh ubuntu@<ip> 'sudo cp genesis.json peers.txt /srv/pureqoin/'
```

## 4. Start

Within a few minutes of each other:

```bash
sudo bash start-node.sh --public     # on pqn-v1 (also serves the explorer)
sudo bash start-node.sh              # on pqn-v2, v3, v4
sudo bash status.sh                  # height should rise every ~30 s when idle
```

## 5. Secure the stake before opening the faucet (important)

Each founder earns block rewards (80 % of issuance goes to the proposer:
roughly 700 test PQN per validator per hour). Once **any four accounts** have
bonded at least 1 PQN, the validator set is chosen by bond size. If the
founders have not bonded, four strangers with faucet coins could become the
whole validator set. So, on **every** validator, about an hour after launch:

```bash
sudo bash auto-bond.sh --install     # bonds rewards now and then every hour
```

Check with `status.sh`: `mode` changes to `stake` with the four founders
listed with large weights. Only then open the faucet.

The faucet pays **0.5 PQN** per claim (below the 1 PQN minimum bond), once per
24 h per account and per IP, at most 500 PQN per day in total. Its total
output in a day is under one hour of a single founder's rewards.

## 6. Public endpoints (Cloudflare, free)

1. Cloudflare dashboard → **Zero Trust** → Networks → **Tunnels** → Create a
   tunnel (type *Cloudflared*), name `pureqoin-testnet`. Copy the token.
2. On pqn-v1: `sudo bash start-tunnel.sh <token>`
3. In the tunnel's **Public Hostnames** tab add:
   * `testnet.pureqoin.com` → `http://localhost:27600` (explorer at `/`, API at `/v1/…`)
   * `faucet.pureqoin.com` → `http://localhost:8090`
4. Faucet: on pqn-v1 `sudo bash start-faucet.sh` (prints the faucet address),
   then on any validator `sudo bash fund-faucet.sh <faucet address> 5000PQN`.
5. **Rate limit** (Security → WAF → Rate limiting rules; the free plan has
   one rule): *URI path is in* `/v1/tx`, `/claim` → *20 requests per 10 seconds
   per IP* → Block for 10 s.
6. **Uptime alerts**: add HTTP monitors for
   `https://testnet.pureqoin.com/v1/health` (503 when no block for 2 minutes)
   and `https://faucet.pureqoin.com/health` (503 when the faucet is empty).

## 7. Operating

| Task | Command (on a server) |
|---|---|
| Health | `sudo bash status.sh` |
| Logs | `sudo docker logs -f --tail 50 pqn-node` |
| Upgrade (all validators, coordinated) | `sudo bash upgrade.sh <git tag> [--public]` |
| Refill the faucet | `sudo bash fund-faucet.sh <faucet address> 5000PQN` |
| Reset the network | stop all nodes, delete `/srv/pureqoin/chain`, new genesis with a new label (`test-pureqoin-2`; labels must start with `test-`) |

Back up each `/srv/pureqoin/key/secret.key` somewhere offline (encrypted). If a
key is lost the network continues as long as 3 of 4 founders are up, but a
reset is the simple fix on a testnet.

## What this testnet does and does not show

* Shows: real WAN latency between data centres, finality and anchoring over
  days and weeks, upgrades, faucet-driven usage, outside full nodes, and (if
  invited) outside validators running either client.
* Does not show (yet): decentralization. All four founders are run by one
  person with one provider. Outside validators are what change that.
* Known gap (DECISIONS.md, O-1): TVK/2 has no penalty for an **offline**
  validator. At its turns the first round times out before another validator
  proposes, and it still receives those blocks' rewards. Watch for it; it is a
  candidate for TVK/2.1.
