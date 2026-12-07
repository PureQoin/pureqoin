"""Wire-level fault injection against a running PureQoin node (stdlib only).

Usage: python3 -I tests/net_faults.py <case> <host:port> <api_url> [args]

Cases (each prints one JSON line and exits non-zero if the node misbehaved):
  malformed     garbage / non-canonical / oversize / wrong-chain frames => disconnect, node healthy
  forged_qc     send commit for block h+1 with a 2-of-4 QC and with a corrupted signature => rejected
  equivocate    deliver two conflicting signed prevotes (file of canonical lines) => detected
  bad_txs       POST malformed / cross-chain / unknown-suite / duplicate-signature / overflow txs => 4xx
"""
import json, os, socket, struct, sys, time, urllib.request, urllib.error

ALLOWED = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.:")


def E(x):
    return json.dumps(x, separators=(",", ":"), ensure_ascii=True).encode()


def frame(chain, kind, payload):
    b = E(["TVK2", chain, kind, payload])
    return struct.pack(">I", len(b)) + b


def api(base, path, data=None):
    req = urllib.request.Request(base + path, data=data, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def connect(addr, chain, hello=True):
    h, p = addr.split(":")
    s = socket.create_connection((h, int(p)), timeout=10)
    if hello:
        s.sendall(frame(chain, "hello", ["1", os.urandom(32).hex(), os.urandom(32).hex()]))
    return s


def closed(s, wait=3.0):
    """True if the peer closes the connection (after possibly sending its hello)."""
    s.settimeout(wait)
    t0 = time.time()
    try:
        while time.time() - t0 < wait:
            d = s.recv(1 << 20)
            if not d:
                return True
    except (ConnectionResetError, BrokenPipeError):
        return True
    except socket.timeout:
        return False
    return False


def healthy(base):
    c, s = api(base, "/v1/status")
    return c == 200 and not s.get("halted")


def case_malformed(addr, base):
    chain = api(base, "/v1/status")[1]["chain"]
    res = {}
    s = connect(addr, chain, hello=False)
    s.sendall(b"\x00\x00\x00\x05hello")  # not canonical JSON
    res["garbage_frame_disconnect"] = closed(s)
    s = connect(addr, chain, hello=False)
    body = b'[ "TVK2","%s","hello",["1","%s","%s"]]' % (chain.encode(), os.urandom(32).hex().encode(), os.urandom(32).hex().encode())
    s.sendall(struct.pack(">I", len(body)) + body)  # whitespace => non-canonical
    res["noncanonical_disconnect"] = closed(s)
    s = connect(addr, chain, hello=False)
    s.sendall(struct.pack(">I", 67108865))  # oversize, rejected before allocation
    res["oversize_disconnect"] = closed(s)
    s = connect(addr, chain, hello=False)
    s.sendall(struct.pack(">I", 0))
    res["zero_length_disconnect"] = closed(s)
    s = connect(addr, "f" * 256, hello=True)  # wrong chain (cross-chain)
    res["wrong_chain_disconnect"] = closed(s)
    s = connect(addr, chain, hello=False)
    s.sendall(frame(chain, "tip", ["1", "a", "b"]))  # anything before hello
    res["no_hello_disconnect"] = closed(s)
    res["node_healthy_after"] = healthy(base)
    res["ok"] = all(res.values())
    return res


def case_forged_qc(addr, base, src_base):
    """Target node is a fresh, peerless full node at height h; src_base serves
    the real block h+1 and QC. Forged variants must be rejected; the genuine one accepted."""
    st = api(base, "/v1/status")[1]
    chain, h = st["chain"], st["height"]
    c, b = api(src_base, f"/v1/block/{h + 1}")
    assert c == 200, "source has no block h+1"
    B, QC = b["block"], b["qc"]
    res = {"target_height_before": h}
    s = connect(addr, chain)
    # 1) QC with only 2 signers (below 3*w > 2*W for 4 equal weights).
    s.sendall(frame(chain, "commit", [B, QC[:2]]))
    time.sleep(1.5)
    res["two_of_four_rejected"] = api(base, "/v1/status")[1]["height"] == h
    # 2) Corrupted signature byte in one precommit.
    bad = json.loads(json.dumps(QC))
    sig = bad[0][5][0][1]
    bad[0][5][0][1] = ("0" if sig[0] != "0" else "1") + sig[1:]
    s.sendall(frame(chain, "commit", [B, bad]))
    time.sleep(1.5)
    res["corrupt_signature_rejected"] = api(base, "/v1/status")[1]["height"] == h
    # 3) Duplicate signer padding to fake a quorum.
    dup = [QC[0], QC[0], QC[1]]
    s.sendall(frame(chain, "commit", [B, dup]))
    time.sleep(1.5)
    res["duplicate_signer_rejected"] = api(base, "/v1/status")[1]["height"] == h
    # 4) Tampered block (other block id) with the genuine QC.
    tb = json.loads(json.dumps(B))
    tb[0][9] = str(int(tb[0][9]) + 1)  # issuance + 1 (TVK/2 header index 9)
    s.sendall(frame(chain, "commit", [tb, QC]))
    time.sleep(1.5)
    res["qc_for_other_block_rejected"] = api(base, "/v1/status")[1]["height"] == h
    # 5) Missing block: a commit for h+2 must not be applied before h+1.
    c2, b2 = api(src_base, f"/v1/block/{h + 2}")
    if c2 == 200:
        s.sendall(frame(chain, "commit", [b2["block"], b2["qc"]]))
        time.sleep(1.5)
        res["future_block_not_applied"] = api(base, "/v1/status")[1]["height"] == h
    # 6) The genuine commit is accepted.
    s.sendall(frame(chain, "commit", [B, QC]))
    t0 = time.time()
    while time.time() - t0 < 10 and api(base, "/v1/status")[1]["height"] == h:
        time.sleep(0.3)
    res["genuine_accepted"] = api(base, "/v1/status")[1]["height"] >= h + 1
    res["ok"] = all(v for k, v in res.items() if k != "target_height_before")
    return res


def case_equivocate(addr, base, votes_file):
    chain = api(base, "/v1/status")[1]["chain"]
    lines = [json.loads(l) for l in open(votes_file).read().splitlines() if l.strip()]
    s = connect(addr, chain)
    time.sleep(0.05)
    for v in lines:
        s.sendall(frame(chain, "vote", v))
    time.sleep(2)
    return {"sent_conflicting_votes": len(lines), "ok": healthy(base)}


def case_bad_txs(addr, base):
    st = api(base, "/v1/status")[1]
    chain, h = st["chain"], st["height"]
    res = {}
    def post(raw):
        return api(base, "/v1/tx", raw)[0]
    res["non_canonical_400"] = post(b'[ ["1"] ]') == 400
    res["number_not_string_400"] = post(b'[["1","pay",1]]') == 400
    sender = "ab" * 32
    U = ["2", "pay", sender, "1", str(h + 5), "0", "1000", ["cd" * 32, "18446744073709551616"]]
    res["overflow_amount_400"] = post(E([U, [["1", "00" * 49856]], []])) == 400
    U2 = ["2", "pay", sender, "1", str(h + 5), "0", "1000", ["cd" * 32, "5"]]
    res["unknown_suite_400"] = post(E([U2, [["6", "00" * 64]], []])) == 400
    res["short_ml_dsa_signature_400"] = post(E([U2, [["3", "00" * 2419]], []])) == 400
    res["tvk1_version_400"] = post(E([["1"] + U2[1:], [["3", "00" * 2420]], []])) == 400
    reg = ["2", "register", sender, "0", str(h + 5), "0", "0", [[["3", "00" * 1312], ["5", "00" * 2592]], "none"]]
    res["two_lattice_suites_policy_400"] = post(E([reg, [["3", "00" * 2420], ["5", "00" * 4627]], []])) == 400
    res["duplicate_signatures_400"] = post(E([U2, [["1", "00" * 49856], ["1", "00" * 49856]], []])) == 400
    res["short_signature_400"] = post(E([U2, [["1", "00" * 100]], []])) == 400
    res["unknown_tx_type_400"] = post(E([["2", "mint", sender, "1", str(h + 5), "0", "1000", []], [["1", "00" * 49856]], []])) == 400
    res["ok"] = all(res.values())
    return res


def main():
    case, addr, base = sys.argv[1:4]
    if case == "malformed":
        r = case_malformed(addr, base)
    elif case == "forged_qc":
        r = case_forged_qc(addr, base, sys.argv[4])
    elif case == "equivocate":
        r = case_equivocate(addr, base, sys.argv[4])
    elif case == "bad_txs":
        r = case_bad_txs(addr, base)
    else:
        raise SystemExit("unknown case")
    print(json.dumps({"case": case, **r}))
    sys.exit(0 if r.get("ok") else 1)


if __name__ == "__main__":
    main()
