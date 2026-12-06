#!/usr/bin/env python3
"""Tests for pqn_verify.py (stdlib unittest; run with `python3 -I test_verifier.py`).

Positive: full replay of fixtures/chain-sample against MANIFEST.json, supply
milestones (2 PQN after block 1, 8 PQN after block 4), informative state files
compared only after recomputation, protocol vectors, NIST ACVP SLH-DSA KATs.
Negative: mutated copies of the fixture in a temp dir must be rejected with a
specific reason code at the expected height.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pqn_verify as pv  # noqa: E402

REPO = os.path.dirname(HERE)
FIXTURE = os.path.join(REPO, "fixtures", "chain-sample")
KAT = os.path.join(REPO, "fixtures", "kat", "slh-dsa-acvp.json")

_CRYPTO = None


def crypto():
    global _CRYPTO
    if _CRYPTO is None:
        _CRYPTO = pv.SlhDsa()
    return _CRYPTO


def read_block(d, h):
    with open(os.path.join(d, "blocks", "%08d.tvk" % h), "rb") as f:
        return pv.decode(f.read()[:-1])


def write_block(d, h, obj=None, raw=None):
    path = os.path.join(d, "blocks", "%08d.tvk" % h)
    if os.path.lexists(path):
        os.unlink(path)
    with open(path, "wb") as f:
        f.write(raw if raw is not None else pv.encode(obj) + b"\n")


class TempExport:
    """Real-file copy of genesis + blocks 1..upto of the fixture (no states/)."""

    def __init__(self, upto=6, skip=()):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqn-neg-")
        self.dir = self.tmp.name
        os.mkdir(os.path.join(self.dir, "blocks"))
        shutil.copyfile(os.path.join(FIXTURE, "genesis.json"), os.path.join(self.dir, "genesis.json"))
        for h in range(1, upto + 1):
            if h in skip:
                continue
            name = "%08d.tvk" % h
            shutil.copyfile(os.path.join(FIXTURE, "blocks", name), os.path.join(self.dir, "blocks", name))

    def __enter__(self):
        return self.dir

    def __exit__(self, *a):
        self.tmp.cleanup()


def run_verifier(d):
    v = pv.Verifier(d, crypto())
    try:
        v.run()
    except pv.VerifyError as e:
        return v, e
    return v, None


def flip_hex(s, i):
    c = s[i]
    return s[:i] + ("0" if c != "0" else "1") + s[i + 1:]


class TestCodec(unittest.TestCase):
    def test_spec_vectors(self):
        for obj, want in pv.VECTORS:
            self.assertEqual(pv.H(obj), want)
        self.assertEqual(pv.sum_v1([["a", "3"], ["b", "7"], ["c", "2"]]), ["3", "12", "2", "7"])

    def test_encode_matches_json_dumps(self):
        x = ["1", ["a", [], ["b-c.d:e_F", ""]], "0"]
        self.assertEqual(pv.encode(x), json.dumps(x, separators=(",", ":"), ensure_ascii=True).encode())

    def test_decode_roundtrip(self):
        for s in (b'[]', b'["a"]', b'[[],[[]],""]', b'"x"', b'["A-z_0.9:"]'):
            self.assertEqual(pv.encode(pv.decode(s)), s)

    def test_decode_rejects(self):
        bad = [b'', b'[', b'[]]', b'[] ', b' []', b'["a", "b"]', b'["a",]', b'[,"a"]', b'["a""b"]',
               b'[1]', b'[true]', b'[null]', b'[{}]', b'["a\\u0041"]', b'["a b"]', b'["\xc3\xa9"]',
               b'["a"]\n', b'["a/b"]', b"['a']", b'[]' + b'[]']
        for s in bad:
            with self.assertRaises(pv.VerifyError, msg=repr(s)) as cm:
                pv.decode(s)
            self.assertEqual(cm.exception.code, "noncanonical")

    def test_depth_limit(self):
        ok = b"[" * 16 + b"]" * 16
        pv.decode(ok)
        with self.assertRaises(pv.VerifyError):
            pv.decode(b"[" * 17 + b"]" * 17)

    def test_integer_schema(self):
        for good in ("0", "1", "18446744073709551615"):
            pv.as_u64(good, "x", "x")
        for badv in ("", "01", "-1", "+1", "18446744073709551616", "1.0", "a"):
            with self.assertRaises(pv.VerifyError):
                pv.as_u64(badv, "x", "x")

    def test_issuance(self):
        self.assertEqual(pv.issuance(1), 200000000)
        self.assertEqual(pv.issuance(31536000), 200000000)
        self.assertEqual(pv.issuance(31536001), 100000000)
        self.assertEqual(pv.issuance(31536000 * 5 + 1), 10000000)
        self.assertEqual(pv.issuance(2 ** 64 - 1), 10000000)


class _AcceptAllSigner:
    """SIMULATION ONLY (unit tests of channel state logic): accepts every signature.
    Never used for chain verification."""

    def verify(self, alg, pk, sig, msg, context=b""):
        return True


class TestCompanionChecks(unittest.TestCase):
    """'Compact self-contained checks' printed after the protocol text in
    docs/MASTER-PROMPT.md."""

    def test_canonical_bytes(self):
        x = ["TVK1", "test", "test-chain", ["0", "abc"]]
        self.assertEqual(pv.encode(x), b'["TVK1","test","test-chain",["0","abc"]]')

    def test_rewards(self):
        self.assertEqual(pv.issuance(1), 200000000)
        self.assertEqual(sum(pv.issuance(h) for h in range(1, 5)), 800000000)
        self.assertEqual(pv.issuance(31536001), 100000000)

    def _channel_env(self):
        v = pv.Verifier(None, _AcceptAllSigner())
        v.chain = "c" * 256
        st = pv.State()
        v.state = st
        pol = [["1", "ab" * 64]]
        A, B = pv.Account("a" * 64, pol), pv.Account("b" * 64, [["1", "cd" * 64]])
        st.accounts = {A.id: A, B.id: B}
        cid = "e" * 256
        st.channels[cid] = {"id": cid, "A": A.id, "B": B.id, "deposit": 1000, "policyA": A.policy,
                            "policyB": B.policy, "seq": 0, "balA": 1000, "balB": 0, "close_height": 0}
        w = [["1", "00" * 49856]]
        return v, st, A, B, cid, [w, w]

    def test_channel_rules(self):
        v, st, A, B, cid, W = self._channel_env()
        with self.assertRaises(pv.VerifyError):   # 701/300 does not sum to deposit
            v.tx_channel_close(10, None, A, [cid, [cid, "1", "701", "300"], W], None, [])
        v.tx_channel_close(10, None, A, [cid, [cid, "1", "700", "300"], W], None, [])
        ch = st.channels[cid]
        self.assertEqual((ch["seq"], ch["balA"], ch["balB"], ch["close_height"]), (1, 700, 300, 110))
        v.tx_channel_challenge(110, None, B, [cid, [cid, "2", "600", "400"], W], None, [])  # at deadline
        self.assertEqual((ch["seq"], ch["close_height"]), (2, 110))
        with self.assertRaises(pv.VerifyError):   # seq 1 cannot replace seq 2
            v.tx_channel_challenge(110, None, A, [cid, [cid, "1", "700", "300"], W], None, [])
        with self.assertRaises(pv.VerifyError):   # after deadline
            v.tx_channel_challenge(111, None, A, [cid, [cid, "3", "700", "300"], W], None, [])
        with self.assertRaises(pv.VerifyError):   # settle not before h > close_height
            v.tx_channel_settle(110, None, A, [cid], None, [])
        v.tx_channel_settle(111, None, A, [cid], None, [])
        self.assertEqual((A.liquid, B.liquid, st.channels), (600, 400, {}))

    def test_refund_close_only_by_A(self):
        v, st, A, B, cid, W = self._channel_env()
        with self.assertRaises(pv.VerifyError):
            v.tx_channel_close(10, None, B, [cid, [cid, "0", "1000", "0"], []], None, [])
        v.tx_channel_close(10, None, A, [cid, [cid, "0", "1000", "0"], []], None, [])


class TestSlhDsaKat(unittest.TestCase):
    """NIST ACVP-Server FIPS 205 vectors (external interface, pure) for our two
    parameter sets, through the same ctypes binding used for the chain."""

    @classmethod
    def setUpClass(cls):
        with open(KAT) as f:
            cls.kat = json.load(f)

    def test_sigver_and_siggen(self):
        n_ok = n_bad = 0
        for g in self.kat["groups"]:
            if g.get("signatureInterface") != "external" or g.get("preHash") != "pure":
                continue
            alg = g["parameterSet"]
            self.assertIn(alg, pv.ALLOWED_ALGS)
            for t in g["tests"]:
                expect = t.get("testPassed", True) if g["kind"] == "sigVer" else True
                got = crypto().verify(alg, bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"]),
                                      bytes.fromhex(t["message"]), bytes.fromhex(t["context"]))
                self.assertEqual(got, expect, "%s %s tcId %s" % (g["kind"], alg, t["tcId"]))
                if expect:
                    n_ok += 1
                else:
                    n_bad += 1
        self.assertGreaterEqual(n_ok, 20)
        self.assertGreaterEqual(n_bad, 20)

    def test_only_two_algorithms(self):
        with self.assertRaises(ValueError):
            crypto().verify("ML-DSA-65", b"\0" * 64, b"", b"")


class TestFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(FIXTURE, "MANIFEST.json")) as f:
            cls.manifest = json.load(f)
        cls.v = pv.Verifier(FIXTURE, crypto(), compare_states=True)
        cls.v.run()   # raises on any failure

    def test_manifest(self):
        st = self.v.state
        m = self.manifest
        self.assertEqual(self.v.chain, m["chain"])
        self.assertEqual(st.height, m["tip"])
        self.assertEqual(st.height, 117)
        self.assertEqual(self.v.tip_block_id, m["tip_block_id"])
        self.assertEqual(st.root(), m["tip_state_root"])
        self.assertEqual(st.supply, m["supply"])
        self.assertEqual(st.supply, st.holdings())

    def test_supply_milestones(self):
        by_h = {e["height"]: e for e in self.v.heights}
        self.assertEqual(by_h[1]["supply"], 2 * pv.ATOMS_PER_PQN)
        self.assertEqual(by_h[4]["supply"], 8 * pv.ATOMS_PER_PQN)
        for e in self.v.heights:
            self.assertEqual(e["supply"], e["height"] * 200000000)

    def test_all_tx_types_exercised(self):
        seen = {t["type"] for e in self.v.heights for t in e["txs"]}
        self.assertEqual(seen, set(pv.TX_TYPES))

    def test_informative_states_agree(self):
        # states/*.tvk were compared only after our own recomputation of each state
        mism = [d for d in self.v.diagnostics if "informative" in d]
        self.assertEqual(mism, [])

    def test_signatures_counted(self):
        s = self.v.stats
        self.assertEqual(s["by_kind"]["qc"], 117 * 3 * 2)
        self.assertGreater(s["by_kind"]["tx"], 0)
        self.assertEqual(s["by_kind"]["consent"], 2)
        self.assertEqual(s["by_kind"]["evidence"], 4)
        self.assertEqual(s["by_kind"]["channel"], 6)

    def test_cli(self):
        cmd = [sys.executable, "-I", os.path.join(HERE, "pqn_verify.py"), FIXTURE, "--quiet",
               "--expect-root", self.manifest["tip_state_root"], "--expect-supply", str(self.manifest["supply"])]
        p = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rep = json.loads(p.stdout)
        self.assertTrue(rep["summary"]["ok"])
        self.assertEqual(rep["summary"]["final_root"], self.manifest["tip_state_root"])
        bad = cmd[:5] + ["--expect-root", "00" * 128]
        p = subprocess.run(bad, capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["summary"]["error"]["code"], "expectation")


class TestNegative(unittest.TestCase):
    def assertRejected(self, d, code, height, needle=None):
        v, e = run_verifier(d)
        self.assertIsNotNone(e, "mutated export was accepted")
        self.assertEqual((e.code, e.height), (code, height), "%s at %s: %s" % (e.code, e.height, e.message))
        self.assertTrue(e.message)
        if needle:
            self.assertIn(needle, e.message)
        return e

    def test_baseline_prefix_ok(self):
        with TempExport(upto=6) as d:
            v, e = run_verifier(d)
            self.assertIsNone(e)
            self.assertEqual(v.state.height, 6)

    def test_qc_flipped_signature_byte(self):
        with TempExport(upto=4) as d:
            b = read_block(d, 3)
            wit = b[1][1][5]
            wit[1][1] = flip_hex(wit[1][1], 2000)
            write_block(d, 3, b)
            self.assertRejected(d, "qc_signature", 3, "invalid suite 2")

    def test_qc_only_two_signers(self):
        with TempExport(upto=4) as d:
            b = read_block(d, 3)
            b[1] = b[1][:2]
            write_block(d, 3, b)
            self.assertRejected(d, "qc_quorum", 3, "3*sum > 2*total")

    def test_qc_duplicated_signer(self):
        with TempExport(upto=4) as d:
            b = read_block(d, 3)
            b[1] = [b[1][0], b[1][1], b[1][1]]
            write_block(d, 3, b)
            self.assertRejected(d, "qc_duplicate", 3, "duplicate signer")

    def test_qc_from_other_block(self):
        with TempExport(upto=4) as d:
            b2, b3 = read_block(d, 2), read_block(d, 3)
            b3[1] = b2[1]
            write_block(d, 3, b3)
            self.assertRejected(d, "qc_mismatch", 3)

    def test_tampered_tx_amount_fails_witness(self):
        # block 9: single pay; a forger changes the amount and recomputes tx_root
        with TempExport(upto=10) as d:
            b = read_block(d, 9)
            U = b[0][1][0][0]
            self.assertEqual(U[1], "pay")
            U[7][1] = str(int(U[7][1]) + 1)
            b[0][0][5] = pv.H(["txs", b[0][1]])
            write_block(d, 9, b)
            self.assertRejected(d, "tx_witness", 9, "tx witness")

    def test_tampered_tx_amount_raw(self):
        with TempExport(upto=10) as d:
            b = read_block(d, 9)
            b[0][1][0][0][7][1] = str(int(b[0][1][0][0][7][1]) + 1)
            write_block(d, 9, b)
            self.assertRejected(d, "tx_root", 9)

    def test_wrong_issuance(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][8] = "200000001"
            write_block(d, 2, b)
            self.assertRejected(d, "issuance", 2, "R(2)")

    def test_wrong_proposer(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][7] = read_block(d, 1)[0][0][7]
            write_block(d, 2, b)
            self.assertRejected(d, "proposer", 2)

    def test_wrong_new_root(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][4] = flip_hex(b[0][0][4], 10)
            write_block(d, 2, b)
            self.assertRejected(d, "new_root", 2)

    def test_noncanonical_whitespace(self):
        with TempExport(upto=3) as d:
            with open(os.path.join(d, "blocks", "00000002.tvk"), "rb") as f:
                raw = f.read()
            write_block(d, 2, raw=raw.replace(b'","', b'", "', 1))
            self.assertRejected(d, "noncanonical", 2)

    def test_missing_trailing_newline(self):
        with TempExport(upto=3) as d:
            with open(os.path.join(d, "blocks", "00000002.tvk"), "rb") as f:
                raw = f.read()
            write_block(d, 2, raw=raw[:-1])
            self.assertRejected(d, "noncanonical", 2)

    def test_wrong_chain_genesis(self):
        with TempExport(upto=3) as d:
            gp = os.path.join(d, "genesis.json")
            with open(gp, "rb") as f:
                g = pv.decode(f.read()[:-1])
            g[1] = "test-fixture-2"   # a different (valid) chain
            with open(gp, "wb") as f:
                f.write(pv.encode(g) + b"\n")
            self.assertRejected(d, "parent", 1)

    def test_non_test_genesis_label(self):
        with TempExport(upto=1) as d:
            gp = os.path.join(d, "genesis.json")
            with open(gp, "rb") as f:
                g = pv.decode(f.read()[:-1])
            g[1] = "mainnet"
            with open(gp, "wb") as f:
                f.write(pv.encode(g) + b"\n")
            self.assertRejected(d, "genesis", 0, "E-08")

    def test_block_sequence_gap(self):
        with TempExport(upto=25, skip=(20,)) as d:
            self.assertRejected(d, "gap", 20, "block 20 missing")

    def test_cli_exit_code_on_failure(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][8] = "1"
            write_block(d, 2, b)
            p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "pqn_verify.py"), d],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            rep = json.loads(p.stdout)
            self.assertFalse(rep["summary"]["ok"])
            self.assertEqual(rep["summary"]["error"]["code"], "issuance")
            self.assertEqual(rep["summary"]["blocks_verified"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
