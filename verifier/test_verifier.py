#!/usr/bin/env python3
"""Tests for pqn_verify.py (stdlib unittest; run with `python3 -I test_verifier.py`).

* Codec, hash vectors, T5 issuance, sat-v1 assignment rules.
* Known-answer tests of the ctypes OpenSSL binding: NIST ACVP SLH-DSA
  (fixtures/kat/) and ML-DSA (verifier/kat/, external/pure subset).
* fixtures/chain-sample-tvk2: full replay; the root/supply are compared with the
  values the main client reported; the informative tip state file is compared
  only after recomputation.  Tamper tests on real-file copies.
* A synthetic TVK/2 devnet built here with fresh OpenSSL keys (ML-DSA and
  SLH-DSA keygen + signing through ctypes): all 20 transaction kinds, anchors,
  stake transition, evidence, sunset of suites 3 and 5 (validators fall back to
  anchor keys), recovery.  Negative variants of individual blocks are built from
  snapshots and must be rejected with a specific code.
* fixtures/chain-sample-tvk2-full is replayed if present (skipped otherwise).

The block builder below computes header.new_root by running the verifier's own
transition on a copy of the state; so the synthetic chain checks rule
*behaviour* (accept/reject, balances, explicit expected values asserted below),
not agreement with another client.  Agreement with the main client comes from
the fixtures.
"""

import ctypes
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
FIXTURE = os.path.join(REPO, "fixtures", "chain-sample-tvk2")
FIXTURE_FULL = os.path.join(REPO, "fixtures", "chain-sample-tvk2-full")
FIXTURE_SUNSET = os.path.join(REPO, "fixtures", "chain-sample-tvk2-sunset")
SLH_KAT = os.path.join(REPO, "fixtures", "kat", "slh-dsa-acvp.json")
MLDSA_KAT = os.path.join(HERE, "kat", "ml-dsa-acvp-subset.json")

# Values reported by the main client's replay of fixtures/chain-sample-tvk2
# (given in the task statement; only used as expectations, never as input).
FIXTURE_TIP = 18
FIXTURE_ROOT_PREFIX = "36f93ef6d984b715"
FIXTURE_SUPPLY = 8523200000
FIXTURE_ANCHORED = 13

_CRYPTO = None


def crypto():
    global _CRYPTO
    if _CRYPTO is None:
        _CRYPTO = pv.PqCrypto()
    return _CRYPTO


# ---------------------------------------------------------------------------
# Test-only signing through the same libcrypto (keygen + EVP message signing)
# ---------------------------------------------------------------------------

class _Signer:
    def __init__(self, path):
        lib = ctypes.CDLL(path)
        vp = ctypes.c_void_p
        sz = ctypes.c_size_t
        lib.EVP_PKEY_CTX_new_from_name.restype = vp
        lib.EVP_PKEY_CTX_new_from_name.argtypes = [vp, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_PKEY_keygen_init.argtypes = [vp]
        lib.EVP_PKEY_generate.argtypes = [vp, ctypes.POINTER(vp)]
        lib.EVP_PKEY_get_raw_public_key.argtypes = [vp, ctypes.c_char_p, ctypes.POINTER(sz)]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = vp
        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [vp, vp, ctypes.c_char_p]
        lib.EVP_PKEY_CTX_free.restype = None
        lib.EVP_PKEY_CTX_free.argtypes = [vp]
        lib.EVP_SIGNATURE_fetch.restype = vp
        lib.EVP_SIGNATURE_fetch.argtypes = [vp, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_PKEY_sign_message_init.argtypes = [vp, vp, vp]
        lib.EVP_PKEY_sign.argtypes = [vp, ctypes.c_char_p, ctypes.POINTER(sz), ctypes.c_char_p, sz]
        self.lib = lib
        self.algs = {}

    def keygen(self, alg):
        lib = self.lib
        ctx = lib.EVP_PKEY_CTX_new_from_name(None, alg.encode(), None)
        assert ctx and lib.EVP_PKEY_keygen_init(ctx) == 1
        pkey = ctypes.c_void_p()
        assert lib.EVP_PKEY_generate(ctx, ctypes.byref(pkey)) == 1
        lib.EVP_PKEY_CTX_free(ctx)
        n = ctypes.c_size_t(0)
        assert lib.EVP_PKEY_get_raw_public_key(pkey, None, ctypes.byref(n)) == 1
        buf = ctypes.create_string_buffer(n.value)
        assert lib.EVP_PKEY_get_raw_public_key(pkey, buf, ctypes.byref(n)) == 1
        return pkey, buf.raw[:n.value]

    def sign(self, alg, pkey, msg):
        lib = self.lib
        if alg not in self.algs:
            self.algs[alg] = lib.EVP_SIGNATURE_fetch(None, alg.encode(), None)
        ctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        try:
            assert lib.EVP_PKEY_sign_message_init(ctx, self.algs[alg], None) == 1
            n = ctypes.c_size_t(0)
            assert lib.EVP_PKEY_sign(ctx, None, ctypes.byref(n), msg, len(msg)) == 1
            buf = ctypes.create_string_buffer(n.value)
            assert lib.EVP_PKEY_sign(ctx, buf, ctypes.byref(n), msg, len(msg)) == 1
            return buf.raw[:n.value]
        finally:
            lib.EVP_PKEY_CTX_free(ctx)


_SIGNER = None


def signer():
    global _SIGNER
    if _SIGNER is None:
        _SIGNER = _Signer(crypto().path)
    return _SIGNER


class Key:
    def __init__(self, suite):
        self.suite = suite
        self.alg = pv.SUITES[suite][0]
        self.pkey, pk = signer().keygen(self.alg)
        self.pk = pk.hex()

    def sign(self, msg):
        return signer().sign(self.alg, self.pkey, msg).hex()


class Ident:
    """An account id plus the keys of one policy."""

    def __init__(self, suites, aid=None, keys=None):
        self.id = aid or os.urandom(32).hex()
        self.keys = keys if keys is not None else [Key(s) for s in suites]

    @property
    def policy(self):
        return [[k.suite, k.pk] for k in self.keys]

    def wit(self, chain, tag, obj):
        msg = pv.encode([pv.DOMAIN, tag, chain, obj])
        return [[k.suite, k.sign(msg)] for k in self.keys]


class Val(Ident):
    """A validator: account policy = anchor policy (suites 1, 2); vote key suite 5."""

    def __init__(self):
        super().__init__(("1", "2"))
        self.vote = Ident(("5",), aid=self.id)

    @property
    def anchor(self):
        return self   # signs with the anchor keys


def rpolicy_commit(ident):
    return pv.H(["recovery", ident.policy])


# ---------------------------------------------------------------------------
# Synthetic chain builder
# ---------------------------------------------------------------------------

T0 = 1800000000000


class Builder:
    def __init__(self, vals, params=("10000", "10000", "10000"), label="test-synthetic", t0=T0):
        self.vals = sorted(vals, key=lambda x: x.id)
        self.genesis = ["2", label, str(t0), list(params),
                        [[x.id, x.vote.policy, x.policy] for x in self.vals]]
        self.v = pv.Verifier(None, crypto())
        self.v.load_genesis_bytes(pv.encode(self.genesis) + b"\n")
        self.chain = self.v.chain
        self.by_id = {x.id: x for x in self.vals}
        self.snaps = {}
        self.raw = {}

    def fork(self, h):
        """A builder positioned before block h (state h-1)."""
        b = Builder.__new__(Builder)
        b.__dict__.update(self.__dict__)
        b.v = self.snaps[h].clone()
        b.snaps, b.raw = {}, {}
        return b

    @property
    def st(self):
        return self.v.state

    def tx(self, who, typ, args, extra=None, signer_ident=None, nonce=None, pol_ver=None, fee=None,
           expiry=None):
        st = self.st
        h = st.height + 1
        if typ == "register":
            n, p, f = 0, 0, 0
        else:
            a = st.accounts[who.id]
            n, p, f = a.nonce + 1, a.policy_version, pv.TX_FEE
        U = ["2", typ, who.id, str(n if nonce is None else nonce), str(h + 10 if expiry is None else expiry),
             str(p if pol_ver is None else pol_ver), str(f if fee is None else fee), args]
        W = (signer_ident or who).wit(self.chain, "tx", U)
        if callable(extra):
            extra = extra(U)
        return [U, W, extra if extra is not None else []]

    def txid(self, T):
        return pv.H(["tx", self.chain, T[0]])

    def quorum_signers(self, validators):
        total = sum(v[1] for v in validators)
        out, w = [], 0
        for v in validators:
            out.append(v[0])
            w += v[1]
            if 3 * w > 2 * total:
                break
        return out

    def cert(self, tag, obj, signers=None, validators=None):
        validators = validators if validators is not None else self.st.validators
        signers = signers if signers is not None else self.quorum_signers(validators)
        return [[vid, self.by_id[vid].wit(self.chain, tag, obj)] for vid in sorted(signers)]

    def anchor_cert(self, signers=None):
        a = self.st.anchor
        assert a[3] != "none", "no pending anchor target"
        tgt = [str(a[2]), a[3]]
        return [tgt[0], tgt[1], self.cert("anchor", tgt, signers)]

    def make_block(self, txs, cert=None, dt=2000, qc_signers=None, header_patch=None, sort=True,
                   vote_with=None, qc_patch=None):
        v = self.v
        st = v.state
        h = st.height + 1
        cert = cert if cert is not None else []
        if sort:
            txs = sorted(txs, key=self.txid)
        t = st.time + dt
        proposer = st.validators[(h - 1) % len(st.validators)][0]
        header = ["2", str(h), str(t), v.tip_block_id, st.root(), "0" * 256, pv.H(["txs", txs]),
                  pv.H(["validators", st.validators_canonical()]), proposer,
                  str(pv.issuance(st.time, t, v.genesis_time)), pv.H(["anchor", cert])]
        B = [header, txs, cert]
        try:
            header[5] = v.clone().apply_block(h, B, None, check_qc=False, check_new_root=False)
        except pv.VerifyError:
            pass    # invalid block on purpose: keep the placeholder root
        if header_patch:
            header_patch(header)
        bid = pv.H(["block", B])
        signers = qc_signers if qc_signers is not None else self.quorum_signers(st.validators)
        members = {x[0]: x for x in st.validators}
        QC = []
        for vid in signers:
            m = members.get(vid)
            if vote_with is not None:
                use_vote = vote_with == "vote"
            else:
                use_vote = m is not None and pv.is_live(m[2], st.sunset)
            ident = self.by_id[vid].vote if use_vote else self.by_id[vid]
            body = [str(h), "0", "precommit", bid, vid]
            QC.append(body + [ident.wit(self.chain, "vote", body)])
        if qc_patch:
            QC = qc_patch(QC)
        return pv.encode([B, QC]) + b"\n"

    def commit(self, txs=(), **kw):
        h = self.st.height + 1
        raw = self.make_block(list(txs), **kw)
        self.snaps[h] = self.v.clone()
        self.v.verify_block(h, raw)
        self.raw[h] = raw
        return raw

    def attempt(self, raw):
        """Verify a candidate next block on a copy; return the VerifyError (or None)."""
        c = self.v.clone()
        try:
            c.verify_block(c.state.height + 1, raw)
        except pv.VerifyError as e:
            return e
        return None

    def export(self, d):
        os.makedirs(os.path.join(d, "blocks"), exist_ok=True)
        with open(os.path.join(d, "genesis.json"), "wb") as f:
            f.write(pv.encode(self.genesis) + b"\n")
        for h, raw in self.raw.items():
            with open(os.path.join(d, "blocks", "%08d.tvk" % h), "wb") as f:
                f.write(raw)


def flip_hex(s, i):
    c = s[i]
    return s[:i] + ("0" if c != "0" else "1") + s[i + 1:]


# ---------------------------------------------------------------------------
# Codec / vectors
# ---------------------------------------------------------------------------

class TestCodec(unittest.TestCase):
    def test_spec_vectors(self):
        for obj, want in pv.VECTORS:
            self.assertEqual(pv.H(obj), want)
        self.assertEqual(pv.sum_v1([["a", "3"], ["b", "7"], ["c", "2"]]), ["3", "12", "2", "7"])

    def test_encode_matches_json_dumps(self):
        x = ["2", ["a", [], ["b-c.d:e_F", ""]], "0", "-17"]
        self.assertEqual(pv.encode(x), json.dumps(x, separators=(",", ":"), ensure_ascii=True).encode())

    def test_domain_tag(self):
        self.assertEqual(pv.encode([pv.DOMAIN, "tx", "c", ["0"]]), b'["TVK2","tx","c",["0"]]')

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
        pv.decode(b"[" * 16 + b"]" * 16)
        with self.assertRaises(pv.VerifyError):
            pv.decode(b"[" * 17 + b"]" * 17)

    def test_integer_schema(self):
        for good in ("0", "1", "18446744073709551615"):
            pv.as_u64(good, "x", "x")
        for badv in ("", "01", "-1", "+1", "18446744073709551616", "1.0", "a"):
            with self.assertRaises(pv.VerifyError):
                pv.as_u64(badv, "x", "x")

    def test_issuance_t5(self):
        g = T0
        self.assertEqual(pv.issuance(g, g + 2000, g), 200000000)          # 2 PQN per 2 s
        self.assertEqual(pv.issuance(g, g + 1, g), 100000)
        self.assertEqual(pv.issuance(g, g + 3600000, g), 60000 * 100000)  # dt capped at 60 s
        year = 31536000000
        self.assertEqual(pv.issuance(g + year - 1, g + year + 999, g), 1000 * 100000)   # era of prior.time
        self.assertEqual(pv.issuance(g + year, g + year + 1000, g), 1000 * 50000)
        self.assertEqual(pv.issuance(g + 4 * year, g + 4 * year + 1000, g), 1000 * 6250)
        self.assertEqual(pv.issuance(g + 5 * year, g + 5 * year + 1000, g), 1000 * 5000)  # tail
        self.assertEqual(pv.issuance(g + 500 * year, g + 500 * year + 1000, g), 1000 * 5000)
        self.assertEqual(pv.issuance(g - 5, g + 5, g), 10 * 100000)        # prior < genesis: era 0

    def test_sat_v1(self):
        # x1=T x2=F x3=T -> byte 0b101 = "05"
        self.assertIsNone(pv.sat_v1_check(3, [["1", "-2"], ["3"], ["-1", "2", "3"]], "05"))
        self.assertIn("clause 0", pv.sat_v1_check(3, [["-1"]], "05"))
        self.assertIn("unused high bits", pv.sat_v1_check(3, [["1"]], "0d"))
        self.assertIn("hex", pv.sat_v1_check(9, [["1"]], "01"))            # needs 2 bytes
        self.assertIsNone(pv.sat_v1_check(9, [["9"], ["-8"]], "0001"))     # var 9 = byte 1 bit 0
        self.assertIsNone(pv.sat_v1_check(8, [["8"]], "80"))               # all 8 bits used
        self.assertIn("hex", pv.sat_v1_check(8, [["8"]], "8G"))

    def test_policy_rules(self):
        k = {s: "ab" * pv.SUITES[s][1] for s in pv.SUITES}
        pv.check_policy([["1", k["1"]], ["5", k["5"]]], "x", "p")        # H + L ok
        pv.check_policy([["4", k["4"]]], "x", "p")
        for bad in ([], [["3", k["3"]], ["5", k["5"]]],                    # two lattice suites
                    [["2", k["2"]], ["1", k["1"]]], [["1", k["1"]], ["1", k["1"]]],
                    [["6", "ab"]], [["3", k["4"]]], [["1", k["1"]], ["2", k["2"]], ["3", k["3"]]]):
            with self.assertRaises(pv.VerifyError, msg=repr(bad)[:60]):
                pv.check_policy(bad, "x", "p")
        self.assertTrue(pv.is_live([["1", k["1"]], ["3", k["3"]]], {"3"}))
        self.assertFalse(pv.is_live([["3", k["3"]]], {"3"}))
        with self.assertRaises(pv.VerifyError):
            pv.check_hash_policy([["1", k["1"]], ["4", k["4"]]], "x", "p")


# ---------------------------------------------------------------------------
# KATs
# ---------------------------------------------------------------------------

class TestKat(unittest.TestCase):
    def _run_groups(self, groups):
        n_ok = n_bad = 0
        for g in groups:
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
        return n_ok, n_bad

    def test_slh_dsa_acvp(self):
        with open(SLH_KAT) as f:
            kat = json.load(f)
        groups = [g for g in kat["groups"]
                  if g.get("signatureInterface") == "external" and g.get("preHash") == "pure"]
        n_ok, n_bad = self._run_groups(groups)
        self.assertGreaterEqual(n_ok, 20)
        self.assertGreaterEqual(n_bad, 20)

    def test_ml_dsa_acvp(self):
        with open(MLDSA_KAT) as f:
            kat = json.load(f)
        n_ok, n_bad = self._run_groups(kat["groups"])
        self.assertEqual(n_ok, 9 + 12)
        self.assertEqual(n_bad, 36)
        self.assertEqual({g["parameterSet"] for g in kat["groups"]}, {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})

    def test_sign_verify_roundtrip_all_suites(self):
        for s, (alg, pkb, sigb, _fam) in pv.SUITES.items():
            if s == "2":
                continue   # SHAKE-256s signing is slow; covered by the KATs and the synthetic chain
            k = Key(s)
            self.assertEqual(len(k.pk), 2 * pkb)
            sig = bytes.fromhex(k.sign(b"msg"))
            self.assertEqual(len(sig), sigb)
            self.assertTrue(crypto().verify(alg, bytes.fromhex(k.pk), sig, b"msg"))
            self.assertFalse(crypto().verify(alg, bytes.fromhex(k.pk), sig, b"msh"))
            bad = bytearray(sig)
            bad[17] ^= 1
            self.assertFalse(crypto().verify(alg, bytes.fromhex(k.pk), bytes(bad), b"msg"))
            self.assertFalse(crypto().verify(alg, bytes.fromhex(k.pk), sig, b"msg", b"ctx"))
        # wrong-length public key / cross-algorithm key are rejected
        k = Key("4")
        sig = bytes.fromhex(k.sign(b"m"))
        self.assertFalse(crypto().verify("ML-DSA-87", bytes.fromhex(k.pk), sig, b"m"))
        self.assertFalse(crypto().verify("ML-DSA-65", bytes.fromhex(k.pk)[:-1], sig, b"m"))

    def test_only_registry_algorithms(self):
        with self.assertRaises(ValueError):
            crypto().verify("ED25519", b"\0" * 32, b"", b"")
        self.assertEqual(set(pv.ALLOWED_ALGS), {"SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-256s",
                                                "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})


# ---------------------------------------------------------------------------
# fixtures/chain-sample-tvk2
# ---------------------------------------------------------------------------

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
    """Real-file copy of genesis + blocks 1..upto of a fixture (no states/)."""

    def __init__(self, upto=FIXTURE_TIP, skip=(), src=FIXTURE):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqn-neg-")
        self.dir = self.tmp.name
        os.mkdir(os.path.join(self.dir, "blocks"))
        shutil.copyfile(os.path.join(src, "genesis.json"), os.path.join(self.dir, "genesis.json"))
        for h in range(1, upto + 1):
            if h in skip:
                continue
            name = "%08d.tvk" % h
            shutil.copyfile(os.path.join(src, "blocks", name), os.path.join(self.dir, "blocks", name))

    def __enter__(self):
        return self.dir

    def __exit__(self, *a):
        self.tmp.cleanup()


def run_verifier_chain(d):
    v = pv.Verifier(d, crypto())
    v.load_genesis()
    return v.chain


def run_verifier(d):
    v = pv.Verifier(d, crypto())
    try:
        v.run()
    except pv.VerifyError as e:
        return v, e
    return v, None


class TestFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = pv.Verifier(FIXTURE, crypto(), compare_states=True)
        cls.v.run()   # raises on any failure

    def test_tip_root_supply(self):
        st = self.v.state
        self.assertEqual(st.height, FIXTURE_TIP)
        self.assertTrue(st.root().startswith(FIXTURE_ROOT_PREFIX), st.root()[:32])
        self.assertEqual(st.supply, FIXTURE_SUPPLY)
        self.assertEqual(st.supply, st.holdings())
        self.assertEqual(st.anchor[0], FIXTURE_ANCHORED)
        self.assertEqual(st.sunset, set())

    def test_supply_is_sum_of_time_issuance(self):
        # independent of the transition code: R from header times only
        with open(os.path.join(FIXTURE, "genesis.json"), "rb") as f:
            g = pv.decode(f.read()[:-1])
        prev, total = int(g[2]), 0
        for h in range(1, FIXTURE_TIP + 1):
            t = int(read_block(FIXTURE, h)[0][0][2])
            total += min(t - prev, 60000) * 100000
            prev = t
        self.assertEqual(total, FIXTURE_SUPPLY)

    def test_informative_states_agree(self):
        self.assertGreaterEqual(getattr(self.v, "states_compared", 0), 1)
        self.assertEqual([d for d in self.v.diagnostics if "informative" in d], [])

    def test_anchors_and_txs(self):
        by_h = {e["height"]: e for e in self.v.heights}
        self.assertEqual(by_h[9]["anchor"].get("certified"), 7)
        self.assertEqual(by_h[15]["anchor"].get("certified"), 13)
        self.assertEqual([t["type"] for t in by_h[6]["txs"]], ["register"])
        self.assertEqual([t["type"] for t in by_h[7]["txs"]], ["pay"])
        s = self.v.stats["by_kind"]
        self.assertEqual(s["qc"], FIXTURE_TIP * 3)
        self.assertEqual(s["anchor"], 2 * 4 * 2)

    def test_cli(self):
        root = self.v.state.root()
        cmd = [sys.executable, "-I", os.path.join(HERE, "pqn_verify.py"), FIXTURE, "--quiet",
               "--expect-root", root, "--expect-supply", str(FIXTURE_SUPPLY), "--expect-tip", str(FIXTURE_TIP)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        s = json.loads(p.stdout)["summary"]
        self.assertTrue(s["ok"])
        self.assertEqual((s["tip"], s["final_root"], s["final_supply"], s["anchored_height"], s["sunset"]),
                         (FIXTURE_TIP, root, FIXTURE_SUPPLY, FIXTURE_ANCHORED, []))
        self.assertGreater(s["signatures"]["verified"], 0)
        self.assertIn("time", s)
        bad = cmd[:5] + ["--expect-root", "00" * 128]
        p = subprocess.run(bad, capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["summary"]["error"]["code"], "expectation")


class TestFixtureNegative(unittest.TestCase):
    def assertRejected(self, d, code, height, needle=None):
        v, e = run_verifier(d)
        self.assertIsNotNone(e, "mutated export was accepted")
        self.assertEqual((e.code, e.height), (code, height), "%s at %s: %s" % (e.code, e.height, e.message))
        if needle:
            self.assertIn(needle, e.message)
        return e

    def test_baseline_prefix_ok(self):
        with TempExport(upto=7) as d:
            v, e = run_verifier(d)
            self.assertIsNone(e)
            self.assertEqual(v.state.height, 7)

    def test_qc_flipped_signature(self):
        with TempExport(upto=4) as d:
            b = read_block(d, 3)
            b[1][1][5][0][1] = flip_hex(b[1][1][5][0][1], 1000)
            write_block(d, 3, b)
            self.assertRejected(d, "qc_signature", 3, "invalid suite 5")

    def test_qc_below_quorum(self):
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
            self.assertRejected(d, "qc_duplicate", 3)

    def test_qc_from_other_block(self):
        with TempExport(upto=4) as d:
            b2, b3 = read_block(d, 2), read_block(d, 3)
            b3[1] = b2[1]
            write_block(d, 3, b3)
            self.assertRejected(d, "qc_mismatch", 3)

    def test_tampered_pay_amount(self):
        with TempExport(upto=8) as d:
            b = read_block(d, 7)
            U = b[0][1][0][0]
            self.assertEqual(U[1], "pay")
            U[7][1] = str(int(U[7][1]) + 1)
            write_block(d, 7, b)
            self.assertRejected(d, "tx_root", 7)
            b[0][0][6] = pv.H(["txs", b[0][1]])     # forger recomputes tx_root
            write_block(d, 7, b)
            self.assertRejected(d, "tx_witness", 7, "invalid suite 1")

    def test_wrong_root(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][5] = flip_hex(b[0][0][5], 10)
            write_block(d, 2, b)
            self.assertRejected(d, "new_root", 2)

    def test_wrong_old_root(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][4] = flip_hex(b[0][0][4], 10)
            write_block(d, 2, b)
            self.assertRejected(d, "old_root", 2)

    def test_wrong_issuance(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][9] = str(int(b[0][0][9]) + 1)
            write_block(d, 2, b)
            self.assertRejected(d, "issuance", 2, "dt=")

    def test_time_not_increasing(self):
        with TempExport(upto=3) as d:
            b1, b2 = read_block(d, 1), read_block(d, 2)
            b2[0][0][2] = b1[0][0][2]
            write_block(d, 2, b2)
            self.assertRejected(d, "time", 2)

    def test_wrong_proposer_and_set_root(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][8] = read_block(d, 1)[0][0][8]
            write_block(d, 2, b)
            self.assertRejected(d, "proposer", 2)
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][7] = flip_hex(b[0][0][7], 3)
            write_block(d, 2, b)
            self.assertRejected(d, "set_root", 2)

    def test_bad_anchor_cert(self):
        with TempExport(upto=9) as d:
            b = read_block(d, 9)
            b[0][2][2][1][1][0][1] = flip_hex(b[0][2][2][1][1][0][1], 500)
            write_block(d, 9, b)
            self.assertRejected(d, "anchor_root", 9)
            b[0][0][10] = pv.H(["anchor", b[0][2]])
            write_block(d, 9, b)
            self.assertRejected(d, "anchor_cert", 9, "invalid suite 1")
        with TempExport(upto=9) as d:   # cert reduced below quorum
            b = read_block(d, 9)
            b[0][2][2] = b[0][2][2][:2]
            b[0][0][10] = pv.H(["anchor", b[0][2]])
            write_block(d, 9, b)
            self.assertRejected(d, "anchor_cert", 9, "3*sum > 2*total")
        with TempExport(upto=9) as d:   # cert dropped: the next block's old_root differs
            b = read_block(d, 9)
            b[0][2] = []
            b[0][0][10] = pv.H(["anchor", []])
            write_block(d, 9, b)
            self.assertRejected(d, "new_root", 9)

    def test_anchor_cert_wrong_target(self):
        with TempExport(upto=9) as d:   # move block 9's cert into block 8 (pending is 7 only after 8)
            b8, b9 = read_block(d, 8), read_block(d, 9)
            b8[0][2] = b9[0][2]
            b8[0][0][10] = pv.H(["anchor", b8[0][2]])
            write_block(d, 8, b8)
            self.assertRejected(d, "anchor_cert", 8, "no pending")

    def test_noncanonical(self):
        with TempExport(upto=3) as d:
            with open(os.path.join(d, "blocks", "00000002.tvk"), "rb") as f:
                raw = f.read()
            write_block(d, 2, raw=raw.replace(b'","', b'", "', 1))
            self.assertRejected(d, "noncanonical", 2)
            write_block(d, 2, raw=raw[:-1])
            self.assertRejected(d, "noncanonical", 2)

    def test_genesis_variants(self):
        def patch(fn, code, height, needle=None):
            with TempExport(upto=2) as d:
                gp = os.path.join(d, "genesis.json")
                with open(gp, "rb") as f:
                    g = pv.decode(f.read()[:-1])
                fn(g)
                with open(gp, "wb") as f:
                    f.write(pv.encode(g) + b"\n")
                self.assertRejected(d, code, height, needle)
        patch(lambda g: g.__setitem__(1, "test-other"), "parent", 1)         # other chain id
        patch(lambda g: g.__setitem__(1, "mainnet"), "genesis", 0, "E-08")
        patch(lambda g: g.__setitem__(0, "1"), "genesis", 0, "TVK/2 only")
        patch(lambda g: g[3].__setitem__(0, "9999"), "genesis", 0, "anchor_ms")
        patch(lambda g: g[4][0].__setitem__(1, g[4][1][1]), "genesis", 0)     # reused vote key
        patch(lambda g: g[4][0].__setitem__(1, [["4", "00" * 1952]]), "genesis", 0, "vote policy")

    def test_block_sequence_gap(self):
        with TempExport(upto=6, skip=(4,)) as d:
            self.assertRejected(d, "gap", 4, "block 4 missing")

    def test_cli_exit_code_on_failure(self):
        with TempExport(upto=3) as d:
            b = read_block(d, 2)
            b[0][0][9] = "1"
            write_block(d, 2, b)
            p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "pqn_verify.py"), d, "--quiet"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            s = json.loads(p.stdout)["summary"]
            self.assertFalse(s["ok"])
            self.assertEqual(s["error"]["code"], "issuance")
            self.assertEqual(s["blocks_verified"], 1)


def _replay_against_expected(tc, path):
    """Replay `path` from scratch, then (only afterwards) compare with the main
    client's expected.json if the directory has one."""
    v = pv.Verifier(path, crypto(), compare_states=True)
    v.run()
    st = v.state
    tc.assertEqual(st.supply, st.holdings())
    tc.assertEqual([d for d in v.diagnostics if "informative" in d], [])
    ep = os.path.join(path, "expected.json")
    if os.path.exists(ep):
        with open(ep) as f:
            m = json.load(f)
        mine = {"tip": st.height, "state_root": st.root(), "supply": str(st.supply), "pool": str(st.pool),
                "time": str(st.time), "anchored_height": st.anchor[0], "mode": st.mode,
                "sunset": sorted(st.sunset, key=int), "validators": len(st.validators)}
        for key, val in mine.items():
            if key in m:
                tc.assertEqual(m[key], val, key)
        if "tx_kinds_covered" in m:
            seen = {t["type"] for e in v.heights for t in e["txs"]}
            tc.assertEqual(sorted(seen), sorted(m["tx_kinds_covered"]))
    return v


@unittest.skipUnless(os.path.isdir(os.path.join(FIXTURE_FULL, "blocks")), "fixtures/chain-sample-tvk2-full not present")
class TestFixtureFull(unittest.TestCase):
    def test_replay(self):
        v = _replay_against_expected(self, FIXTURE_FULL)
        seen = {t["type"] for e in v.heights for t in e["txs"]}
        self.assertEqual(seen, set(pv.TX_TYPES))
        self.assertEqual(v.state.sunset, {"4"})
        self.assertEqual(v.state.mode, "stake")
        ev = [x["event"] for e in v.heights for x in e.get("jobs", [])]
        self.assertIn("paid_unchecked", ev)
        self.assertIn("paid_verify_timeout", ev)
        self.assertIn("verifying", ev)

    def test_tamper_late_block(self):
        tip = len(os.listdir(os.path.join(FIXTURE_FULL, "blocks")))
        hs = [h for h in range(1, tip + 1) if any(T[0][1] == "sunset" for T in read_block(FIXTURE_FULL, h)[0][1])]
        self.assertTrue(hs)
        sh = hs[0]
        with TempExport(upto=sh, src=FIXTURE_FULL) as d:
            b = read_block(d, sh)
            T = next(T for T in b[0][1] if T[0][1] == "sunset")   # flip one sunset-cert signature
            cert = T[0][7][1]
            cert[0][1][0][1] = flip_hex(cert[0][1][0][1], 77)
            b[0][1] = sorted(b[0][1], key=lambda T: pv.H(["tx", run_verifier_chain(d), T[0]]))
            b[0][0][6] = pv.H(["txs", b[0][1]])                    # forger recomputes tx_root
            write_block(d, sh, b)
            v, e = run_verifier(d)
            self.assertIsNotNone(e)
            self.assertEqual(e.height, sh)
            self.assertIn(e.code, ("tx_witness", "tx_rule"))


@unittest.skipUnless(os.path.isdir(os.path.join(FIXTURE_SUNSET, "blocks")), "fixtures/chain-sample-tvk2-sunset not present")
class TestFixtureSunset(unittest.TestCase):
    """Live-network export that sunsets suites 3 (h12), 5 (h16) and 2 (h22)."""

    def test_replay(self):
        v = _replay_against_expected(self, FIXTURE_SUNSET)
        self.assertEqual(v.state.sunset, {"2", "3", "5"})
        self.assertGreaterEqual(getattr(v, "states_compared", 0), 1)
        # T6 with the prior state's sunset: the block that sunsets suite 5 still
        # carries an ML-DSA-87 QC; the next one is signed with SLH-DSA anchor keys.
        # The sunset height is read from the chain (the fixture is regenerated by `make sunset`).
        tip = len(os.listdir(os.path.join(FIXTURE_SUNSET, "blocks")))
        s5 = next(h for h in range(1, tip + 1) if any(T[0][1] == "sunset" and T[0][7][0] == "5" for T in read_block(FIXTURE_SUNSET, h)[0][1]))
        suites = {h: {tuple(w[0] for w in V[5]) for V in read_block(FIXTURE_SUNSET, h)[1]} for h in (s5, s5 + 1)}
        self.assertEqual(suites, {s5: {("5",)}, s5 + 1: {("1", "2")}})

    def test_vote_key_qc_after_sunset_rejected(self):
        with TempExport(upto=17, src=FIXTURE_SUNSET) as d:
            b16, b17 = read_block(d, 16), read_block(d, 17)
            V = b17[1][0]
            V[5] = [["5", b16[1][0][5][0][1]]]       # an ML-DSA-87 witness where SLH-DSA is required
            write_block(d, 17, b17)
            v, e = run_verifier(d)
            self.assertEqual((e.code, e.height), ("qc_signing_policy", 17), e and e.message)


# ---------------------------------------------------------------------------
# Synthetic TVK/2 chain: every transaction kind, real signatures
# ---------------------------------------------------------------------------

SUM_ROWS = [["a", "5"], ["b", "7"], ["c", "1"]]
SAT_TASK = ["sat-v1", "3", [["1", "-2"], ["3"], ["-1", "2", "3"]]]   # x1=T x2=F x3=T -> "05"
MODEL = "ab" * 128
PRE1, PRE2 = "11" * 32, "22" * 32
HASH1, HASH2 = pv.H(["preimage", PRE1]), pv.H(["preimage", PRE2])


class World:
    """Builds the synthetic chain once (about 10-20 s, mostly SLH-DSA signing)."""

    def __init__(self):
        self.vals = [Val() for _ in range(4)]
        b = self.b = Builder(self.vals)
        V = sorted(self.vals, key=lambda x: x.id)
        self.V = V
        u = self.u = {}
        u["A"] = Ident(("3",))
        u["B"] = Ident(("4",))
        u["C"] = Ident(("5",))
        u["W"] = Ident(("3",))
        u["W2"] = Ident(("4",))
        u["VF"] = Ident(("4",))
        u["X"] = Ident(("3",))
        self.rA = Ident(("1",))          # A's first recovery policy
        self.rA2 = Ident(("1",))         # A's second recovery policy
        self.rC = Ident(("1",))
        self.A4 = Ident(("4",), aid=u["A"].id)   # A after recovery
        self.X4 = Ident(("4",), aid=u["X"].id)   # X after rotate
        self.Xval = Val()                         # X's validator keys
        self.Xval.id = u["X"].id
        self.Xval.vote.id = u["X"].id
        b.by_id[self.Xval.id] = self.Xval        # signs votes/anchors once X is a validator
        self.ids = {}
        self.events = {}
        A, B, C, W, W2, VF, X = (u[k] for k in ("A", "B", "C", "W", "W2", "VF", "X"))
        chain = b.chain
        tx = b.tx

        b.commit([], dt=60000)                                                   # h1
        regs = [tx(A, "register", [A.policy, rpolicy_commit(self.rA)])]
        regs += [tx(x, "register", [x.policy, "none"]) for x in (B, C, W, W2, VF, X)]
        b.commit(regs, dt=60000)                                                 # h2
        v0 = V[0]
        b.commit([tx(v0, "pay", [A.id, "4000000000"])])                          # h3 (SLH dual)
        b.commit([tx(A, "pay", [B.id, "1000000000"])])                           # h4
        b.commit([tx(A, "pay", [C.id, "500000000"]), tx(B, "pay", [W.id, "100000000"])])   # h5
        self.anchor_target = (b.st.anchor[2], b.st.anchor[3])
        b.commit([tx(A, "pay", [VF.id, "100000000"]), tx(B, "pay", [X.id, "500000000"]),
                  tx(C, "pay", [W2.id, "100000000"])], cert=b.anchor_cert())     # h6
        # h7: set_recovery (existing commitment -> new), set_recovery (none -> c), rotate
        b.commit([
            tx(A, "set_recovery", [rpolicy_commit(self.rA2)],
               extra=lambda U: [self.rA.policy, self.rA.wit(chain, "recovery", U)]),
            tx(C, "set_recovery", [rpolicy_commit(self.rC)]),
            tx(X, "rotate", [self.X4.policy], extra=lambda U: self.X4.wit(chain, "consent", U)),
        ])
        self.chan1_tx = tx(A, "channel_open", [B.id, "100000000"])
        self.chan2_tx = tx(C, "channel_open", [VF.id, "50000000"])
        self.vk_tx = tx(X, "validator_keys", [self.Xval.vote.policy, self.Xval.policy],
                        signer_ident=self.X4,
                        extra=lambda U: [self.Xval.vote.wit(chain, "consent", U),
                                         self.Xval.wit(chain, "consent", U)])
        b.commit([self.chan1_tx, self.chan2_tx, self.vk_tx])                     # h8
        self.chan1, self.chan2 = b.txid(self.chan1_tx), b.txid(self.chan2_tx)
        t9 = b.st.time + 2000
        self.sum_tx = tx(A, "job_open", [W.id, str(t9 + 60000), "3000000", "1000", ["sum-v1", SUM_ROWS]])
        self.sat_tx = tx(B, "job_open", [W.id, str(t9 + 60000), "2000000", "0", SAT_TASK])
        self.inf1_tx = tx(C, "job_open", [W.id, str(t9 + 60000), "4000000", "0",
                                          ["infer-v1", MODEL, ["1", "2", "3"], "8", VF.id, "1000000",
                                           "10000000", "2000000"]])
        self.inf2_tx = tx(VF, "job_open", [W.id, str(t9 + 60000), "1000000", "0",
                                           ["infer-v1", MODEL, ["9"], "4", B.id, "0", "0", "0"]])
        b.commit([self.sum_tx, self.sat_tx, self.inf1_tx, self.inf2_tx,
                  tx(X, "bond", ["100000000"], signer_ident=self.X4)])          # h9
        self.sum_id, self.sat_id = b.txid(self.sum_tx), b.txid(self.sat_tx)
        self.inf1, self.inf2 = b.txid(self.inf1_tx), b.txid(self.inf2_tx)
        # channel 1 state seq 1: A 60M, B 20M, lock HASH1 a->b 20M
        t10 = b.st.time + 2000
        self.C1 = [self.chan1, "1", "60000000", "20000000", [[HASH1, "ab", "20000000", str(t10 + 100000)]]]
        self.W1 = [A.wit(chain, "channel", self.C1), B.wit(chain, "channel", self.C1)]
        locks2 = sorted([[HASH1, "ab", "20000000", str(t10 + 100000)], [HASH2, "ba", "10000000", str(t10 + 11000)]])
        self.C2 = [self.chan1, "2", "50000000", "20000000", locks2]
        self.W2s = [A.wit(chain, "channel", self.C2), B.wit(chain, "channel", self.C2)]
        self.inf3_tx = tx(A, "job_open", [W2.id, str(t10 + 3000), "5000000", "0",
                                          ["infer-v1", MODEL, ["7"], "2", VF.id, "1000000", "5000000", "1000000"]])
        b.commit([tx(W, "job_claim", [self.sum_id, pv.sum_v1(SUM_ROWS)]),
                  tx(B, "channel_close", [self.chan1, self.C1, self.W1]),
                  tx(C, "channel_close", [self.chan2, [self.chan2, "0", "50000000", "0", []], []]),
                  self.inf3_tx])                                                 # h10
        self.inf3 = b.txid(self.inf3_tx)
        b.commit([tx(W, "job_claim", [self.sat_id, "05"]),
                  tx(X, "channel_reveal", [self.chan1, PRE1], signer_ident=self.X4),
                  tx(W2, "job_accept", [self.inf3])])                            # h11
        t12 = b.st.time + 2000
        self.sat2_tx = tx(B, "job_open", [W2.id, str(t12 + 1000), "1500000", "0", SAT_TASK])
        self.inf4_tx = tx(VF, "job_open", [W2.id, str(t12 + 60000), "3000000", "0",
                                           ["infer-v1", MODEL, ["5"], "3", C.id, "1000000", "0", "1000000"]])
        b.commit([tx(W, "job_accept", [self.inf1]),
                  tx(A, "channel_challenge", [self.chan1, self.C2, self.W2s]),
                  self.sat2_tx, self.inf4_tx])                                   # h12
        self.sat2, self.inf4 = b.txid(self.sat2_tx), b.txid(self.inf4_tx)
        b.commit([tx(W, "job_claim", [self.inf1, ["4", "5"]]),
                  tx(W2, "job_accept", [self.inf4])])                            # h13
        b.commit([tx(W, "job_accept", [self.inf2]),
                  tx(A, "job_refund", [self.inf3]),
                  tx(B, "job_refund", [self.sat2]),
                  tx(W2, "job_claim", [self.inf4, ["6"]])])                      # h14 (inf1 -> verifying)
        b.commit([tx(VF, "job_verify", [self.inf1, "fail"]),
                  tx(W, "job_claim", [self.inf2, ["1", "2"]])])                  # h15 (inf4 -> verifying)
        b.commit([tx(B, "channel_settle", [self.chan1]),
                  tx(C, "channel_settle", [self.chan2])], dt=2000)              # h16 (inf2 paid unchecked)
        b.commit([tx(x, "bond", ["500000000"]) for x in V])                      # h17
        # h18: evidence: V[2] double-signs prevotes at height 17
        off = V[2]
        bodies = [["17", "0", "prevote", t * 256, off.id] for t in ("a", "b")]
        self.ev_votes = [body + [off.vote.wit(chain, "vote", body)] for body in bodies]
        b.commit([tx(B, "evidence", self.ev_votes)])                              # h18
        b.commit([])                                                             # h19
        b.commit([])                                                             # h20 (stake transition)
        b.commit([], dt=10000)                                                   # h21 (inf4 verify timeout)
        b.commit([tx(X, "unbond", [], signer_ident=self.X4)])                    # h22
        self.sun3_tx = tx(B, "sunset", ["3", b.cert("sunset", ["3"])])
        b.commit([self.sun3_tx])                                                 # h23
        self.recover_tx = tx(A, "recover", [self.rA2.policy, self.A4.policy], signer_ident=self.rA2,
                             extra=lambda U: self.A4.wit(chain, "consent", U))
        b.commit([self.recover_tx])                                              # h24
        b.commit([tx(B, "sunset", ["5", b.cert("sunset", ["5"])])])             # h25
        b.commit([])                                                             # h26 (QC by anchor keys)


_WORLD = None


def world():
    global _WORLD
    if _WORLD is None:
        _WORLD = World()
    return _WORLD


class TestSynthetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = world()
        cls.b = cls.w.b
        cls.by_h = {e["height"]: e for e in cls.b.v.heights}

    def bal(self, name, h=None):
        st = self.b.snaps[h + 1].state if h is not None else self.b.st
        return st.accounts[self.w.u[name].id].liquid

    def test_all_tx_kinds_exercised(self):
        seen = {t["type"] for e in self.b.v.heights for t in e["txs"]}
        self.assertEqual(seen, set(pv.TX_TYPES))
        self.assertEqual(len(pv.TX_TYPES), 20)

    def test_supply_equals_time_issuance(self):
        st = self.b.st
        self.assertEqual(st.supply, sum(e["issuance"] for e in self.b.v.heights))
        self.assertEqual(st.supply, st.holdings())
        self.assertEqual(self.by_h[1]["issuance"], 6000000000)
        self.assertEqual(self.by_h[3]["issuance"], 200000000)
        self.assertEqual(self.by_h[21]["issuance"], 1000000000)

    def test_export_replays_and_cli(self):
        with tempfile.TemporaryDirectory(prefix="pqn-syn-") as d:
            self.b.export(d)
            p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "pqn_verify.py"), d, "--quiet",
                                "--expect-root", self.b.st.root()], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr)
            s = json.loads(p.stdout)["summary"]
            self.assertEqual(s["sunset"], ["3", "5"])
            self.assertEqual(s["tip"], 26)
            self.assertEqual(s["mode"], "stake")
            self.assertEqual(s["anchored_height"], 1)
            for suite in "12345":
                self.assertGreater(s["signatures"]["valid_by_suite"][suite], 0, suite)
            for kind in pv.SIG_KINDS:
                self.assertGreater(s["signatures"]["valid_by_kind"][kind], 0, kind)

    def test_registration_and_recovery_fields(self):
        st0 = self.b.snaps[3].state
        a = st0.accounts[self.w.u["A"].id]
        self.assertEqual((a.nonce, a.policy_version, a.vkeys, a.recovery),
                         (0, 0, [], rpolicy_commit(self.w.rA)))
        st = self.b.st
        a = st.accounts[self.w.u["A"].id]
        self.assertEqual(a.recovery, rpolicy_commit(self.w.rA2))       # set_recovery at h7; recover keeps it
        self.assertEqual(a.policy, self.w.A4.policy)                     # recovered at h24
        self.assertEqual(a.policy_version, 1)
        self.assertEqual(st.accounts[self.w.u["C"].id].recovery, rpolicy_commit(self.w.rC))
        x = st.accounts[self.w.u["X"].id]
        self.assertEqual((x.policy, x.policy_version), (self.w.X4.policy, 1))
        self.assertEqual(x.vkeys, [self.w.Xval.vote.policy, self.w.Xval.policy])

    def test_anchor(self):
        self.assertEqual(self.by_h[6]["anchor"].get("certified"), 1)
        self.assertEqual(self.w.anchor_target[0], 1)
        # anchor points: every 10 s window crossing at h >= 2 sets pending = (h-1, parent)
        self.assertEqual(self.by_h[2]["anchor"], {"pending": 1})
        self.assertNotIn("anchor", self.by_h[3])
        self.assertEqual(self.by_h[7]["anchor"], {"pending": 6})
        a = self.b.st.anchor
        self.assertEqual(a[0], 1)
        # the pending target is (h-1, header.parent) of the last window-crossing block h
        self.assertEqual(self.by_h[a[2] + 1]["anchor"], {"pending": a[2]})
        self.assertEqual(a[3], self.b.snaps[a[2] + 1].tip_block_id)
        self.assertEqual(a[2], 22)

    def test_jobs(self):
        w, b = self.w, self.b
        ev = {e["height"]: e.get("jobs", []) for e in b.v.heights}
        self.assertEqual([x["event"] for x in ev[14]], ["verifying"])
        self.assertEqual(ev[14][0]["job"], w.inf1)
        self.assertEqual([x["event"] for x in ev[15]], ["verifying"])          # inf4, ppm 1e6
        self.assertEqual([(x["job"], x["event"]) for x in ev[16]], [(w.inf2, "paid_unchecked")])
        self.assertEqual([(x["job"], x["event"]) for x in ev[21]], [(w.inf4, "paid_verify_timeout")])
        self.assertEqual(b.st.jobs, {})
        # sum-v1 claim at h10: worker +reward+match
        self.assertEqual(self.bal("W", 10) - self.bal("W", 9), 3000000 + 1000 - 1000)
        # sat-v1 claim at h11
        self.assertEqual(self.bal("W", 11) - self.bal("W", 10), 2000000 - 1000)
        # inf1 job_accept at h12 debits collateral 10M (+ fee)
        self.assertEqual(self.bal("W", 11) - self.bal("W", 12), 10000000 + 1000)
        # inf1 job_verify fail at h15: sponsor C gets reward+collateral, VF gets verify_fee
        self.assertEqual(self.bal("C", 15) - self.bal("C", 14), 4000000 + 10000000)
        self.assertEqual(self.bal("VF", 15) - self.bal("VF", 14), 2000000 - 1000)
        # inf3 refund at h14 (accepted): sponsor A gets reward + verify_fee + collateral
        self.assertEqual(self.bal("A", 14) - self.bal("A", 13), 5000000 + 1000000 + 5000000 - 1000)
        # sat2 refund (open) at h14
        self.assertEqual(self.bal("B", 14) - self.bal("B", 13), 1500000 - 1000)
        # inf4 timeout at h21: W2 gets reward+collateral(0); sponsor VF gets verify_fee back
        self.assertEqual(self.bal("W2", 21) - self.bal("W2", 20), 3000000)
        self.assertEqual(self.bal("VF", 21) - self.bal("VF", 20), 1000000)
        # job escrow counted in supply while open (checked every block); spot check h12
        st12 = b.snaps[13].state
        self.assertEqual(st12.jobs[w.inf1].escrow(), 4000000 + 2000000 + 10000000)

    def test_channels(self):
        b, w = self.b, self.w
        st11 = b.snaps[12].state
        ch = st11.channels[w.chan1]
        self.assertEqual(ch.revealed, {HASH1})
        self.assertEqual(ch.close_deadline, b.snaps[11].state.time + 10000)
        self.assertEqual(b.snaps[13].state.channels[w.chan1].seq, 2)
        self.assertEqual(b.snaps[13].state.channels[w.chan1].close_deadline, ch.close_deadline)
        # settle at h16: A = 50M; B = 20M + 20M (HASH1 revealed, to B) + 10M (HASH2 unrevealed, back to B)
        self.assertEqual(self.bal("A", 16) - self.bal("A", 15), 50000000)
        self.assertEqual(self.bal("B", 16) - self.bal("B", 15), 50000000 - 1000)
        # refund close of chan2: C gets the deposit back
        self.assertEqual(self.bal("C", 16) - self.bal("C", 15), 50000000 - 1000)
        self.assertEqual(b.st.channels, {})

    def test_stake_transition_and_evidence(self):
        b, V = self.b, self.w.V
        st19 = b.snaps[20].state
        self.assertEqual(st19.mode, "bootstrap")
        self.assertEqual(st19.accounts[V[2].id].bond, 250000000)    # slashed floor(500M/2) at h18
        st = b.snaps[21].state
        self.assertEqual(st.mode, "stake")
        self.assertEqual(self.by_h[20]["epoch"]["transition"], True)
        weights = {x[0]: x[1] for x in st.validators}
        self.assertEqual(weights[self.w.u["X"].id], 100000000)
        self.assertEqual(weights[V[2].id], 250000000)
        self.assertEqual(len(weights), 5)
        self.assertEqual(len(b.st.evidence), 1)
        x = b.st.accounts[self.w.u["X"].id]
        self.assertEqual(x.exit_height, 22 + 2000)

    def test_sunset_fallback(self):
        b = self.b
        self.assertEqual(b.st.sunset, {"3", "5"})
        raw = b.raw[26]
        B, QC = pv.decode(raw[:-1])
        for V in QC:      # h26 QC signed with anchor (SLH-DSA) policies
            self.assertEqual([w[0] for w in V[5]], ["1", "2"])
        B, QC = pv.decode(b.raw[25][:-1])
        for V in QC:      # h25 (block containing the sunset of 5) still voted with vote keys
            self.assertEqual([w[0] for w in V[5]], ["5"])


class TestSyntheticNegative(unittest.TestCase):
    """Each case forks the synthetic chain before height h and offers a modified block."""

    @classmethod
    def setUpClass(cls):
        cls.w = world()

    def reject(self, h, code, needle=None, txs=None, build=None, **kw):
        b = self.w.b.fork(h)
        if build is not None:
            raw = build(b)
        else:
            raw = b.make_block(txs if txs is not None else [], **kw)
        e = b.attempt(raw)
        self.assertIsNotNone(e, "modified block was accepted")
        self.assertEqual((e.code, e.height), (code, h), e.message)
        if needle:
            self.assertIn(needle, e.message)
        return e

    def accept(self, h, txs, build=None, **kw):
        b = self.w.b.fork(h)
        raw = build(b) if build is not None else b.make_block(txs, **kw)
        e = b.attempt(raw)
        self.assertIsNone(e, e and e.message)
        return b

    def U(self):
        return self.w.u

    # -- block level --

    def test_reordered_txs(self):
        b = self.w.b
        raw = pv.decode(b.raw[5][:-1])
        txs = raw[0][1]
        self.assertEqual(len(txs), 2)
        self.reject(5, "tx_order", txs=list(reversed(txs)), sort=False)

    def test_duplicate_sender(self):
        A, B = self.U()["A"], self.U()["B"]
        self.reject(5, "tx_dup_sender", build=lambda b: b.make_block(
            [b.tx(A, "pay", [B.id, "1"]), b.tx(A, "pay", [B.id, "2"])]))

    def test_qc_below_quorum_and_unknown_signer(self):
        V = self.w.V
        self.reject(4, "qc_quorum", qc_signers=sorted([V[0].id, V[1].id]))
        # stake set at h21: weights 500M+250M+100M = 850M of 1850M total: 3*850M < 2*1850M
        self.reject(21, "qc_quorum", qc_signers=sorted([V[2].id, self.U()["X"].id, V[0].id]))
        self.reject(4, "qc_unknown_signer", qc_signers=sorted([V[0].id, V[1].id, V[2].id, self.U()["X"].id]))

    def test_qc_modified_signature(self):
        def patch(QC):
            QC[0][5][0][1] = flip_hex(QC[0][5][0][1], 64)
            return QC
        self.reject(4, "qc_signature", qc_patch=patch)

    def test_sunset_suite_vote(self):
        # after the sunset of suite 5 (h25), a QC signed with the ML-DSA-87 vote keys is rejected
        self.reject(26, "qc_signing_policy", "anchor policy", vote_with="vote")
        # ... and before it, anchor-key votes are not the signing policy either
        self.reject(25, "qc_signing_policy", "vote policy", vote_with="anchor")

    def test_wrong_root_issuance_time(self):
        self.reject(4, "new_root", header_patch=lambda hd: hd.__setitem__(5, flip_hex(hd[5], 7)))
        self.reject(4, "issuance", header_patch=lambda hd: hd.__setitem__(9, str(int(hd[9]) + 1)))
        self.reject(4, "time", dt=0)
        self.reject(4, "anchor_root", header_patch=lambda hd: hd.__setitem__(10, flip_hex(hd[10], 7)))

    def test_bad_anchor_certs(self):
        def flipped(b):
            c = b.anchor_cert()
            c[2][0][1][1][1] = flip_hex(c[2][0][1][1][1], 99)
            return b.make_block([], cert=c)
        self.reject(6, "anchor_cert", "invalid suite 2", build=flipped)

        def wrong_target(b):
            c = b.anchor_cert()
            c[0] = "2"
            return b.make_block([], cert=c)
        self.reject(6, "anchor_cert", "pending target", build=wrong_target)

        def low(b):
            return b.make_block([], cert=b.anchor_cert(signers=[self.w.V[0].id, self.w.V[1].id]))
        self.reject(6, "anchor_cert", "3*sum > 2*total", build=low)

        def outsider(b):
            c = b.anchor_cert()
            Xv = self.w.Xval
            c[2] = sorted(c[2] + [[Xv.id, Xv.wit(b.chain, "anchor", [c[0], c[1]])]])
            return b.make_block([], cert=c)
        self.reject(6, "anchor_cert", "not a member", build=outsider)

    def test_tx_size_limits(self):
        A, B = self.U()["A"], self.U()["B"]
        big = "1" * 600000
        self.reject(5, "tx_limit", "524288", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, big])]))
        # a sunset tx may reach 8388608 bytes: a 600 kB one passes the size check and fails on its cert
        self.reject(5, "tx_rule", "sunset cert", build=lambda b: b.make_block(
            [b.tx(A, "sunset", ["3", [["00" * 32, [["1", big]]]]])]))
        self.reject(5, "tx_limit", "8388608", build=lambda b: b.make_block(
            [b.tx(A, "sunset", ["3", [["00" * 32, [["1", "1" * 8388608]]]]])]))

    def test_register_limit(self):
        idents = [Ident(("3",)) for _ in range(65)]
        self.reject(4, "tx_limit", "64 registrations", build=lambda b: b.make_block(
            [b.tx(x, "register", [x.policy, "none"]) for x in idents]))
        self.accept(4, [self.w.b.fork(4).tx(x, "register", [x.policy, "none"]) for x in idents[:64]])

    # -- transactions --

    def test_tx_common_rules(self):
        A, B = self.U()["A"], self.U()["B"]
        self.reject(5, "tx_nonce", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], nonce=9)]))
        self.reject(5, "tx_fee", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], fee=999)]))
        self.reject(5, "tx_expiry", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], expiry=4)]))
        self.reject(5, "tx_expiry", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], expiry=1006)]))
        self.reject(5, "tx_policy_version", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], pol_ver=1)]))
        self.reject(5, "tx_witness", "invalid suite 3", build=lambda b: b.make_block(
            [b.tx(A, "pay", [B.id, "1"], signer_ident=Ident(("3",), aid=A.id))]))
        self.reject(5, "tx_funds", build=lambda b: b.make_block([b.tx(B, "pay", [A.id, "99999999999"])]))
        self.reject(5, "tx_schema", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"], extra=[[]])]))

    def test_register_rules(self):
        A = self.U()["A"]
        n = Ident(("3", "4"))     # two lattice suites: not a valid policy
        self.reject(4, "tx_schema", "two lattice", build=lambda b: b.make_block(
            [b.tx(n, "register", [n.policy, "none"])]))
        self.reject(4, "tx_rule", "already exists", build=lambda b: b.make_block(
            [b.tx(A, "register", [A.policy, "none"])]))
        m = Ident(("4",))
        self.reject(4, "tx_schema", "recovery", build=lambda b: b.make_block(
            [b.tx(m, "register", [m.policy, "abc"])]))
        # after the sunset of suite 3 a suite-3-only policy cannot register
        k = Ident(("3",))
        self.reject(24, "tx_witness", "not live", build=lambda b: b.make_block(
            [b.tx(k, "register", [k.policy, "none"])]))

    def test_rotate_rules(self):
        A, X = self.U()["A"], self.U()["X"]
        new = Ident(("4",), aid=A.id)
        # A has an open channel at h9 (opened at h8)
        self.reject(9, "tx_rule", "open channel", build=lambda b: b.make_block(
            [b.tx(A, "rotate", [new.policy], extra=lambda U: new.wit(b.chain, "consent", U))]))
        # consent signed by the wrong key
        other = Ident(("4",))
        self.reject(7, "tx_witness", "consent", build=lambda b: b.make_block(
            [b.tx(X, "rotate", [self.w.X4.policy], extra=lambda U: other.wit(b.chain, "consent", U))]))
        # rotate to a dead policy after the sunset of suite 3
        dead = Ident(("3",), aid=self.U()["B"].id)
        self.reject(24, "tx_witness", "not live", build=lambda b: b.make_block(
            [b.tx(self.U()["B"], "rotate", [dead.policy], extra=lambda U: dead.wit(b.chain, "consent", U))]))

    def test_recovery_rules(self):
        A, B = self.U()["A"], self.U()["B"]
        w = self.w
        # set_recovery without revealing the existing commitment
        self.reject(7, "tx_schema", "set_recovery extra", build=lambda b: b.make_block(
            [b.tx(A, "set_recovery", ["none"])]))
        # wrong rpolicy for the commitment
        self.reject(7, "tx_rule", "commitment", build=lambda b: b.make_block(
            [b.tx(A, "set_recovery", ["none"], extra=lambda U: [w.rC.policy, w.rC.wit(b.chain, "recovery", U)])]))
        # rwitness with the wrong tag
        self.reject(7, "tx_witness", "rwitness", build=lambda b: b.make_block(
            [b.tx(A, "set_recovery", ["none"], extra=lambda U: [w.rA.policy, w.rA.wit(b.chain, "tx", U)])]))
        # after sunset 3, A's everyday key is dead
        self.reject(24, "tx_witness", "not live", build=lambda b: b.make_block([b.tx(A, "pay", [B.id, "1"])]))
        # recover with the superseded rpolicy (commitment changed at h7)
        self.reject(24, "tx_rule", "commitment", build=lambda b: b.make_block(
            [b.tx(A, "recover", [w.rA.policy, w.A4.policy], signer_ident=w.rA,
                  extra=lambda U: w.A4.wit(b.chain, "consent", U))]))
        # recover without the new policy's consent
        self.reject(24, "tx_witness", "consent", build=lambda b: b.make_block(
            [b.tx(A, "recover", [w.rA2.policy, w.A4.policy], signer_ident=w.rA2, extra=[])]))
        # recover for an account without commitment (B)
        rb = Ident(("1",))
        self.reject(24, "tx_rule", "no recovery commitment", build=lambda b: b.make_block(
            [b.tx(B, "recover", [rb.policy, w.A4.policy], signer_ident=rb,
                  extra=lambda U: w.A4.wit(b.chain, "consent", U))]))
        # a lattice rpolicy is not a recovery policy
        self.reject(24, "tx_schema", "hash-family", build=lambda b: b.make_block(
            [b.tx(A, "recover", [w.A4.policy, w.A4.policy], signer_ident=w.A4,
                  extra=lambda U: w.A4.wit(b.chain, "consent", U))]))

    def test_validator_keys_and_bond_rules(self):
        w = self.w
        B = self.U()["B"]
        self.reject(5, "tx_rule", "vkeys", build=lambda b: b.make_block([b.tx(B, "bond", ["100000000"])]))
        Xv = w.Xval
        # X is bonded at h10 (bonded at h9)
        self.reject(10, "tx_rule", "bonded", build=lambda b: b.make_block(
            [b.tx(self.U()["X"], "validator_keys", [Xv.vote.policy, Xv.policy], signer_ident=w.X4,
                  extra=lambda U: [Xv.vote.wit(b.chain, "consent", U), Xv.wit(b.chain, "consent", U)])]))
        # a genesis validator is active
        v0 = w.V[0]
        self.reject(4, "tx_rule", "active validator", build=lambda b: b.make_block(
            [b.tx(v0, "validator_keys", [v0.vote.policy, v0.policy],
                  extra=lambda U: [v0.vote.wit(b.chain, "consent", U), v0.wit(b.chain, "consent", U)])]))
        # T4: after the suite-5 sunset (h25) a new account can still declare validator
        # keys; only the anchor consent is checked and the vote consent MUST be []
        nv = Val()
        nv.id = nv.vote.id = B.id
        def vk(b, vote_consent):
            return b.make_block([b.tx(B, "validator_keys", [nv.vote.policy, nv.policy],
                                      extra=lambda U: [vote_consent(U), nv.wit(b.chain, "consent", U)])])
        self.accept(26, [], build=lambda b: vk(b, lambda U: []))
        self.reject(26, "tx_schema", "must be []",
                    build=lambda b: vk(b, lambda U: nv.vote.wit(b.chain, "consent", U)))
        self.reject(26, "tx_schema", "must be []", build=lambda b: vk(b, lambda U: [[]]))
        # ... but the anchor consent still must verify
        self.reject(26, "tx_witness", "anchor consent", build=lambda b: b.make_block(
            [b.tx(B, "validator_keys", [nv.vote.policy, nv.policy],
                  extra=lambda U: [[], nv.wit(b.chain, "tx", U)])]))
        # before the sunset the vote consent is required
        self.reject(25, "tx_witness", "vote consent", build=lambda b: vk(b, lambda U: []))
        # wrong vote policy shape
        n = Ident(("4",))
        self.reject(8, "tx_schema", "vote policy", build=lambda b: b.make_block(
            [b.tx(B, "validator_keys", [n.policy, Xv.policy], extra=[[], []])]))

    def test_evidence_rules(self):
        w = self.w
        B = self.U()["B"]
        # the same offence twice
        self.reject(19, "tx_rule", "already recorded", build=lambda b: b.make_block(
            [b.tx(B, "evidence", w.ev_votes)]))
        # after the sunset of suite 5, lattice-signed votes are no longer evidence
        off = w.V[1]
        bodies = [["24", "0", "precommit", t * 256, off.id] for t in ("c", "d")]
        votes = [body + [off.vote.wit(w.b.chain, "vote", body)] for body in bodies]
        self.reject(26, "tx_witness", "evidence vote1", build=lambda b: b.make_block(
            [b.tx(B, "evidence", votes)]))
        # same votes are valid evidence before the sunset (h25 block, state 24: 5 still live)
        self.accept(25, [w.b.fork(25).tx(B, "evidence", votes)])

    def test_sunset_rules(self):
        B = self.U()["B"]
        self.reject(24, "tx_rule", "already sunset", build=lambda b: b.make_block(
            [b.tx(B, "sunset", ["3", b.cert("sunset", ["3"])])]))
        # signers below quorum (stake weights)
        V = self.w.V
        self.reject(23, "tx_rule", "3*sum > 2*total", build=lambda b: b.make_block(
            [b.tx(B, "sunset", ["3", b.cert("sunset", ["3"], signers=[V[0].id, V[1].id])])]))
        # cert for a different suite
        self.reject(23, "tx_rule", "invalid suite 1", build=lambda b: b.make_block(
            [b.tx(B, "sunset", ["4", b.cert("sunset", ["3"])])]))

    def test_job_rules(self):
        w = self.w
        u = self.U()
        W, W2, A, B, C = u["W"], u["W2"], u["A"], u["B"], u["C"]
        self.reject(10, "tx_rule", "sum-v1", build=lambda b: b.make_block(
            [b.tx(W, "job_claim", [w.sum_id, ["3", "13", "1", "6"]])]))
        self.reject(11, "tx_rule", "clause 1", build=lambda b: b.make_block(
            [b.tx(W, "job_claim", [w.sat_id, "01"])]))                                   # x3 false
        self.reject(11, "tx_rule", "unused high bits", build=lambda b: b.make_block(
            [b.tx(W, "job_claim", [w.sat_id, "0d"])]))
        self.reject(10, "tx_rule", "designated worker", build=lambda b: b.make_block(
            [b.tx(W2, "job_claim", [w.sum_id, pv.sum_v1(SUM_ROWS)])]))
        self.reject(12, "tx_rule", "not accepted", build=lambda b: b.make_block(
            [b.tx(W, "job_claim", [w.inf1, ["1"]])]))
        self.reject(10, "tx_rule", "only for infer-v1", build=lambda b: b.make_block(
            [b.tx(W, "job_accept", [w.sum_id])]))
        self.reject(13, "tx_schema", "1..max_tokens", build=lambda b: b.make_block(
            [b.tx(W, "job_claim", [w.inf1, [str(i) for i in range(9)]])]))
        self.reject(15, "tx_rule", "verifier", build=lambda b: b.make_block(
            [b.tx(B, "job_verify", [w.inf1, "pass"])]))
        self.reject(10, "tx_rule", "deadline not passed", build=lambda b: b.make_block(
            [b.tx(A, "job_refund", [w.sum_id])]))
        self.reject(9, "tx_rule", "deadline", build=lambda b: b.make_block(
            [b.tx(A, "job_open", [W.id, str(b.st.time + 2000), "1", "0", ["sum-v1", SUM_ROWS]])]))
        self.reject(9, "tx_rule", "deadline", build=lambda b: b.make_block(
            [b.tx(A, "job_open", [W.id, str(b.st.time + 2000 + 86400001), "1", "0", ["sum-v1", SUM_ROWS]])]))
        self.reject(9, "tx_rule", "match", build=lambda b: b.make_block(
            [b.tx(A, "job_open", [W.id, str(b.st.time + 9000), "100000000", "10000001", ["sum-v1", SUM_ROWS]])]))
        self.reject(9, "tx_rule", "verifier equals sponsor", build=lambda b: b.make_block(
            [b.tx(C, "job_open", [W.id, str(b.st.time + 9000), "1", "0",
                                  ["infer-v1", MODEL, ["1"], "1", C.id, "0", "0", "0"]])]))
        self.reject(9, "tx_rule", "verifier equals worker", build=lambda b: b.make_block(
            [b.tx(C, "job_open", [W.id, str(b.st.time + 9000), "1", "0",
                                  ["infer-v1", MODEL, ["1"], "1", W.id, "0", "0", "0"]])]))
        self.reject(9, "tx_schema", "literal", build=lambda b: b.make_block(
            [b.tx(B, "job_open", [W.id, str(b.st.time + 9000), "1", "0", ["sat-v1", "3", [["4"]]]])]))
        self.reject(9, "tx_schema", "unknown task", build=lambda b: b.make_block(
            [b.tx(B, "job_open", [W.id, str(b.st.time + 9000), "1", "0", ["pow-v1"]])]))
        # stake mode: match must be 0
        self.reject(22, "tx_rule", "stake mode", build=lambda b: b.make_block(
            [b.tx(C, "job_open", [W.id, str(b.st.time + 9000), "1000", "1", ["sum-v1", SUM_ROWS]])]))
        # verify after the verify deadline (inf1 verifying until t14+10000)
        self.reject(15, "tx_rule", "past verify deadline", build=lambda b: b.make_block(
            [b.tx(u["VF"], "job_verify", [w.inf1, "pass"])], dt=10001))

    def test_channel_rules(self):
        w = self.w
        u = self.U()
        A, B, C, VF = u["A"], u["B"], u["C"], u["VF"]
        # stale challenge (seq 1 after close with seq 1)
        self.reject(12, "tx_rule", "seq not newer", build=lambda b: b.make_block(
            [b.tx(A, "channel_challenge", [w.chan1, w.C1, w.W1])]))
        # wrong preimage
        self.reject(11, "tx_rule", "no lock", build=lambda b: b.make_block(
            [b.tx(C, "channel_reveal", [w.chan1, "33" * 32])]))
        # settle before the deadline
        self.reject(11, "tx_rule", "dispute window", build=lambda b: b.make_block(
            [b.tx(A, "channel_settle", [w.chan1])]))
        # challenge after the deadline (close at t10, deadline t10+10000)
        self.reject(12, "tx_rule", "dispute window over", build=lambda b: b.make_block(
            [b.tx(A, "channel_challenge", [w.chan1, w.C2, w.W2s])], dt=20000))
        # refund close only by A
        self.reject(10, "tx_rule", "refund close", build=lambda b: b.make_block(
            [b.tx(VF, "channel_close", [w.chan2, [w.chan2, "0", "50000000", "0", []], []])]))
        # balances + locks must sum to the deposit
        bad = [w.chan1, "1", "60000000", "20000001", w.C1[4]]
        self.reject(10, "tx_rule", "deposit", build=lambda b: b.make_block(
            [b.tx(B, "channel_close", [w.chan1, bad, w.W1])]))
        # a joint witness by one party only
        self.reject(10, "tx_schema", "W must be", build=lambda b: b.make_block(
            [b.tx(B, "channel_close", [w.chan1, w.C1, w.W1[:1]])]))
        # a witness over a different state
        self.reject(10, "tx_witness", "witnessA", build=lambda b: b.make_block(
            [b.tx(B, "channel_close", [w.chan1, w.C1, [w.W2s[0], w.W1[1]]])]))
        # T9: settle after close_deadline (t10+10000) but before the unrevealed HASH2 lock
        # expires (t10+11000) is rejected; h15 is at t10+10000
        self.reject(16, "tx_rule", "has not expired", build=lambda b: b.make_block(
            [b.tx(B, "channel_settle", [w.chan1])], dt=500))
        # reveal twice
        self.reject(12, "tx_rule", "already revealed", build=lambda b: b.make_block(
            [b.tx(C, "channel_reveal", [w.chan1, PRE1])]))


class TestStateUnits(unittest.TestCase):
    """Rule checks on hand-made states.  _AcceptAll is a SIMULATION signer used
    only where the rule under test is not about signatures."""

    class _AcceptAll:
        def verify(self, alg, pk, sig, msg, context=b""):
            return True

    def env(self):
        v = pv.Verifier(None, self._AcceptAll())
        v.chain = "c" * 256
        v.params = {"anchor_ms": 10000, "dispute_ms": 10000, "verify_ms": 10000}
        st = pv.State()
        v.state = st
        return v, st

    def test_sunset_cannot_kill_both_hash_suites(self):
        v, st = self.env()
        k1, k2, k5 = "ab" * 64, "cd" * 64, "ef" * 2592
        st.validators = [["%064x" % i, 1, [["5", k5]], [["1", k1], ["2", k2]]] for i in range(1, 5)]
        st.sunset = {"2"}
        cert = [[x[0], [["1", "00" * 49856], ["2", "00" * 29792]]] for x in st.validators[:3]]
        with self.assertRaises(pv.VerifyError) as cm:
            v.tx_sunset(1, 0, None, None, ["1", cert], None, [])
        self.assertIn("1 and 2", cm.exception.message)
        v.tx_sunset(1, 0, None, None, ["4", cert], None, [])
        self.assertEqual(st.sunset, {"2", "4"})

    def test_exit_release(self):
        v, st = self.env()
        a = pv.Account("aa" * 32, [["4", "00" * 1952]])
        a.bond, a.exit_height = 7, 40
        st.accounts[a.id] = a
        st.validators = [["bb" * 32, 1, [], []]]
        self.assertEqual(v.release_exits(20), [])
        self.assertEqual(v.release_exits(40), [a.id])
        self.assertEqual((a.liquid, a.bond, a.exit_height), (7, 0, 0))

    def test_membership_liveness(self):
        v, st = self.env()
        vote, anchor = [["5", "11" * 2592]], [["1", "22" * 64], ["2", "33" * 64]]
        for i in range(4):
            a = pv.Account("%064x" % (i + 1), [["4", "44" * 1952]], vkeys=[vote, anchor])
            a.bond = 100000000
            st.accounts[a.id] = a
        st.validators = [["ff" * 32, 1, vote, anchor]]
        st.sunset = {"4"}            # account policies dead -> no candidates
        self.assertFalse(v.membership_update(20)["transition"])
        st.sunset = {"5"}            # T7: a sunset vote policy does not disqualify
        self.assertTrue(v.membership_update(20)["transition"])
        st.sunset = {"2"}            # anchor policy [1,2] still live with 1
        self.assertTrue(v.membership_update(20)["transition"])
        st.sunset = set()
        self.assertTrue(v.membership_update(20)["transition"])
        self.assertEqual(st.mode, "stake")
        self.assertEqual([x[1] for x in st.validators], [100000000] * 4)

    def test_settle_lock_directions(self):
        v, st = self.env()
        A, B = pv.Account("aa" * 32, []), pv.Account("bb" * 32, [])
        st.accounts = {A.id: A, B.id: B}
        c = pv.Channel()
        h = ["%0256x" % i for i in range(1, 5)]
        c.id, c.a, c.b, c.deposit, c.policy_a, c.policy_b = "ee" * 128, A.id, B.id, 100, [], []
        c.seq, c.bal_a, c.bal_b, c.close_deadline = 3, 10, 20, 50
        c.locks = [[h[0], "ab", "1", "9"], [h[1], "ab", "2", "9"], [h[2], "ba", "30", "9"], [h[3], "ba", "37", "9"]]
        c.revealed = {h[0], h[2]}
        st.channels[c.id] = c
        v.tx_channel_settle(5, 51, None, A, [c.id], None, [])
        # A: 10 + 2 (ab unrevealed back to A) + 30 (ba revealed to A) ; B: 20 + 1 + 37
        self.assertEqual((A.liquid, B.liquid), (42, 58))


if __name__ == "__main__":
    unittest.main(verbosity=2)
