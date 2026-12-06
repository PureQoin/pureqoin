#!/usr/bin/env python3
"""pqn_verify.py - independent replay verifier for PureQoin TVK/1 chain exports.

Written only from docs/PROTOCOL.md (TVK/1 1.0.0-rc1), DECISIONS.md (errata
E-01..E-14) and docs/INTEROP.md.  Python 3 standard library only; SHA-512 and
SHA3-512 from hashlib; FIPS 205 SLH-DSA verification through OpenSSL >= 3.5
libcrypto via ctypes (only "SLH-DSA-SHA2-256f" and "SLH-DSA-SHAKE-256s").

Usage:  python3 -I pqn_verify.py <export-dir> [--quiet] [--expect-root HEX]
Exit status: 0 = everything verified, 1 = verification failure, 2 = usage or
environment error (e.g. no suitable libcrypto).
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import sys
import time

U64_MAX = (1 << 64) - 1
ATOMS_PER_PQN = 100000000

# ---- protocol constants (PROTOCOL.md) ----
MAX_DEPTH = 16                      # s.1
MAX_STRING = 8388608                # s.1
MAX_BLOCK_BYTES = 33554432          # s.5, E(B)
MAX_TXS = 256                       # s.5
MAX_TX_BYTES = 524288               # s.5, E(T)
MAX_REGISTER_PER_BLOCK = 16         # s.4
TX_FEE = 1000                       # s.4
EXPIRY_WINDOW = 1000                # s.4
UNBOND_DELAY = 2000                 # s.4
EVIDENCE_WINDOW = 2000              # s.4
EPOCH = 20                          # s.7 devnet
MIN_VALIDATOR_BOND = 100000000      # s.7
MAX_VALIDATORS = 32                 # s.7
CHANNEL_DISPUTE = 100               # s.9
JOB_DEADLINE_WINDOW = 1000          # s.8
JOB_MAX_ROWS = 4096                 # s.8
JOB_MAX_VALUE = 1000000000          # s.8
JOB_MAX_LABEL = 64                  # s.8
BOOTSTRAP_MAX_MATCH = 10000000      # s.8 / E-03
LIMIT_ACCOUNTS = 1000000            # s.3
LIMIT_JOBS = 100000
LIMIT_CHANNELS = 100000
LIMIT_EVIDENCE = 1000000

SUITES = {  # suite -> (OpenSSL algorithm name, signature bytes)
    "1": ("SLH-DSA-SHA2-256f", 49856),
    "2": ("SLH-DSA-SHAKE-256s", 29792),
}
PK_BYTES = 64

TX_TYPES = (
    "register", "pay", "rotate", "bond", "unbond", "evidence",
    "job_open", "job_claim", "job_refund",
    "channel_open", "channel_close", "channel_challenge", "channel_settle",
)


class VerifyError(Exception):
    """A consensus-rule violation (or malformed input)."""

    def __init__(self, code, message, height=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.height = height

    def as_dict(self):
        return {"height": self.height, "code": self.code, "message": self.message}


class EnvironmentProblem(Exception):
    """The verifier cannot run (e.g. no OpenSSL >= 3.5)."""


# ============================================================================
# 1. Canonical encoding (s.1)
# ============================================================================

_STR_CHARS = "A-Za-z0-9_.:\\-"
_RE_STR_TOKEN = re.compile(b'"([' + _STR_CHARS.encode() + b']*)"')
_RE_STR = re.compile("[" + _STR_CHARS + "]*")
_RE_U64 = re.compile("0|[1-9][0-9]*")
_RE_HEX = re.compile("(?:[0-9a-f]{2})*")


def encode(x):
    """E(x): canonical bytes; identical to json.dumps(x, separators=(',',':'),
    ensure_ascii=True) for the permitted value space.  Rejects anything else."""
    out = []
    _enc(x, out, 1)
    return "".join(out).encode("ascii")


def _enc(x, out, depth):
    if isinstance(x, str):
        if len(x) > MAX_STRING or not _RE_STR.fullmatch(x):
            raise VerifyError("encode", "string not encodable: %r" % x[:40])
        out.append('"')
        out.append(x)
        out.append('"')
    elif isinstance(x, list):
        if depth > MAX_DEPTH:
            raise VerifyError("encode", "nesting deeper than %d" % MAX_DEPTH)
        out.append("[")
        first = True
        for y in x:
            if not first:
                out.append(",")
            first = False
            _enc(y, out, depth + 1)
        out.append("]")
    else:
        raise VerifyError("encode", "non-string/array value %r" % type(x).__name__)


def decode(data):
    """Strict decoder: accepts exactly the canonical encoding of a nested array of
    permitted strings, depth <= 16 (outermost array = depth 1), string length
    <= 8388608; and requires decode+re-encode == input bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise VerifyError("noncanonical", "input is not bytes")
    data = bytes(data)
    n = len(data)
    pos = 0
    stack = []
    top = None
    have_top = False
    expect_value = True     # else: expect ',' or ']'
    just_opened = False
    while pos < n:
        if have_top and not stack:
            raise VerifyError("noncanonical", "trailing bytes at offset %d" % pos)
        c = data[pos]
        if expect_value:
            if c == 0x5B:  # [
                new = []
                if stack:
                    stack[-1].append(new)
                else:
                    top, have_top = new, True
                stack.append(new)
                if len(stack) > MAX_DEPTH:
                    raise VerifyError("noncanonical", "nesting deeper than %d" % MAX_DEPTH)
                pos += 1
                just_opened = True
                continue
            if c == 0x5D and just_opened:  # ] closing an empty array
                stack.pop()
                pos += 1
                just_opened = False
                expect_value = False
                continue
            if c == 0x22:  # "
                m = _RE_STR_TOKEN.match(data, pos)
                if m is None:
                    raise VerifyError("noncanonical", "bad string token at offset %d" % pos)
                s = m.group(1).decode("ascii")
                if len(s) > MAX_STRING:
                    raise VerifyError("noncanonical", "string longer than %d" % MAX_STRING)
                if stack:
                    stack[-1].append(s)
                else:
                    top, have_top = s, True
                pos = m.end()
                just_opened = False
                expect_value = False
                continue
            raise VerifyError("noncanonical", "unexpected byte 0x%02x at offset %d" % (c, pos))
        else:
            if not stack:
                raise VerifyError("noncanonical", "trailing bytes at offset %d" % pos)
            if c == 0x2C:  # ,
                pos += 1
                expect_value = True
                just_opened = False
                continue
            if c == 0x5D:  # ]
                stack.pop()
                pos += 1
                continue
            raise VerifyError("noncanonical", "unexpected byte 0x%02x at offset %d" % (c, pos))
    if not have_top or stack:
        raise VerifyError("noncanonical", "truncated input")
    if encode(top) != data:  # cannot differ given the grammar; required by s.1 anyway
        raise VerifyError("noncanonical", "decode+re-encode differs from input")
    return top


def hash_bytes(e):
    return hashlib.sha512(e).hexdigest() + hashlib.sha3_512(e).hexdigest()


def H(x):
    """H(x) = hex(SHA-512(E(x))) || hex(SHA3-512(E(x))), 256 hex chars."""
    return hash_bytes(encode(x))


def sum_v1(rows):
    vals = [int(v) for _, v in rows]
    return [str(len(vals)), str(sum(vals)), str(min(vals)), str(max(vals))]


def issuance(h):
    """R(h) = max(10000000, floor(200000000 / 2^floor((h-1)/31536000))), h >= 1."""
    e = (h - 1) // 31536000
    v = 200000000 >> e if e < 64 else 0   # exponent capped before shift
    return max(10000000, v)


# ---- schema helpers ----

def _is_str(x):
    return isinstance(x, str)


def need(cond, code, msg):
    if not cond:
        raise VerifyError(code, msg)


def as_list(x, n, code, what):
    need(isinstance(x, list), code, "%s: expected array" % what)
    if n is not None:
        need(len(x) == n, code, "%s: expected %d elements, got %d" % (what, n, len(x)))
    return x


def as_u64(x, code, what):
    need(_is_str(x) and _RE_U64.fullmatch(x) is not None, code,
         "%s: not a canonical unsigned integer string: %r" % (what, x if _is_str(x) else type(x).__name__))
    v = int(x)
    need(v <= U64_MAX, code, "%s: exceeds 2^64-1" % what)
    return v


def as_hex(x, nbytes, code, what):
    need(_is_str(x) and len(x) == 2 * nbytes and _RE_HEX.fullmatch(x) is not None, code,
         "%s: expected %d-byte lowercase hex" % (what, nbytes))
    return x


def as_id(x, code, what):
    return as_hex(x, 32, code, what)


def as_hash(x, code, what):
    return as_hex(x, 128, code, what)


def check_policy(p, code, what):
    """[[suite,pk],...], 1..2 entries, sorted by numeric suite, unique, known suites."""
    need(isinstance(p, list) and 1 <= len(p) <= 2, code, "%s: policy must have 1..2 entries" % what)
    prev = 0
    for e in p:
        as_list(e, 2, code, what + " entry")
        s, pk = e
        need(_is_str(s) and s in SUITES, code, "%s: unknown suite %r" % (what, s))
        need(int(s) > prev, code, "%s: suites not strictly ascending" % what)
        prev = int(s)
        as_hex(pk, PK_BYTES, code, what + " public key")
    return p


def check_witness_shape(policy, w, code, what):
    need(isinstance(w, list) and len(w) == len(policy), code,
         "%s: witness must have exactly %d entries" % (what, len(policy)))
    for (s, _pk), e in zip(policy, w):
        as_list(e, 2, code, what + " witness entry")
        ws, sig = e
        need(ws == s, code, "%s: witness suite %r does not match policy suite %s" % (what, ws, s))
        as_hex(sig, SUITES[s][1], code, "%s suite %s signature" % (what, s))


# ============================================================================
# 2. SLH-DSA through OpenSSL libcrypto (s.2)
# ============================================================================

class _OsslParam(ctypes.Structure):
    _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint),
                ("data", ctypes.c_void_p), ("data_size", ctypes.c_size_t),
                ("return_size", ctypes.c_size_t)]


_OSSL_PARAM_OCTET_STRING = 5
_OSSL_PARAM_UNMODIFIED = ctypes.c_size_t(-1).value
ALLOWED_ALGS = ("SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-256s")


def _libcrypto_candidates():
    env = os.environ.get("PQN_LIBCRYPTO")
    if env:
        yield env
    d = os.environ.get("OPENSSL_DIR")
    if d:
        for sub in ("lib", "lib64"):
            for name in ("libcrypto.dylib", "libcrypto.3.dylib", "libcrypto.so.3", "libcrypto.so"):
                yield os.path.join(d, sub, name)
    found = ctypes.util.find_library("crypto")
    if found:
        yield found
    for p in ("/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
              "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
              "/opt/homebrew/lib/libcrypto.dylib",
              "/usr/local/lib/libcrypto.dylib",
              "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
              "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
              "/usr/lib64/libcrypto.so.3",
              "/usr/lib/libcrypto.so.3",
              "/usr/local/lib64/libcrypto.so.3",
              "/usr/local/lib/libcrypto.so.3",
              "/usr/local/ssl/lib64/libcrypto.so.3",
              "/usr/local/ssl/lib/libcrypto.so.3"):
        yield p


class SlhDsa:
    """Minimal ctypes binding: one-shot pure SLH-DSA verification, empty context."""

    def __init__(self):
        errors = []
        seen = set()
        for path in _libcrypto_candidates():
            if path in seen:
                continue
            seen.add(path)
            # macOS system /usr/lib/libcrypto is a LibreSSL stub that aborts the
            # process when loaded directly; never touch it.
            if sys.platform == "darwin" and path.startswith("/usr/lib/"):
                continue
            if os.path.isabs(path) and not os.path.exists(path):
                continue
            try:
                self._bind(path)
                self.path = path
                return
            except (OSError, AttributeError, EnvironmentProblem) as e:
                errors.append("%s: %s" % (path, e))
        raise EnvironmentProblem("no usable OpenSSL >= 3.5 libcrypto with SLH-DSA found "
                                 "(set PQN_LIBCRYPTO or OPENSSL_DIR). Tried: " + "; ".join(errors))

    def _bind(self, path):
        lib = ctypes.CDLL(path)
        lib.OpenSSL_version_num.restype = ctypes.c_ulong
        lib.OpenSSL_version_num.argtypes = []
        num = lib.OpenSSL_version_num()
        if num < 0x30500000:
            raise EnvironmentProblem("version 0x%x < 3.5" % num)
        lib.OpenSSL_version.restype = ctypes.c_char_p
        lib.OpenSSL_version.argtypes = [ctypes.c_int]
        vp = ctypes.c_void_p
        lib.EVP_PKEY_new_raw_public_key_ex.restype = vp
        lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [vp, ctypes.c_char_p, ctypes.c_char_p,
                                                       ctypes.c_char_p, ctypes.c_size_t]
        lib.EVP_PKEY_free.restype = None
        lib.EVP_PKEY_free.argtypes = [vp]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = vp
        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [vp, vp, ctypes.c_char_p]
        lib.EVP_PKEY_CTX_free.restype = None
        lib.EVP_PKEY_CTX_free.argtypes = [vp]
        lib.EVP_SIGNATURE_fetch.restype = vp
        lib.EVP_SIGNATURE_fetch.argtypes = [vp, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_SIGNATURE_free.restype = None
        lib.EVP_SIGNATURE_free.argtypes = [vp]
        lib.EVP_PKEY_verify_message_init.restype = ctypes.c_int
        lib.EVP_PKEY_verify_message_init.argtypes = [vp, vp, vp]
        lib.EVP_PKEY_verify.restype = ctypes.c_int
        lib.EVP_PKEY_verify.argtypes = [vp, ctypes.c_char_p, ctypes.c_size_t,
                                        ctypes.c_char_p, ctypes.c_size_t]
        lib.ERR_clear_error.restype = None
        lib.ERR_clear_error.argtypes = []
        algs = {}
        for name in ALLOWED_ALGS:
            a = lib.EVP_SIGNATURE_fetch(None, name.encode(), None)
            if not a:
                lib.ERR_clear_error()
                raise EnvironmentProblem("EVP_SIGNATURE_fetch(%s) failed" % name)
            algs[name] = a
        self.lib = lib
        self.algs = algs
        self.version = lib.OpenSSL_version(0).decode("ascii", "replace")

    def verify(self, alg, pk, sig, msg, context=b""):
        """True iff `sig` is a valid pure SLH-DSA signature by `pk` on `msg`.
        The chain verifier always uses the empty context (s.2); a non-empty
        context is only used by the NIST ACVP known-answer tests."""
        if alg not in ALLOWED_ALGS:
            raise ValueError("algorithm not permitted: %r" % alg)
        lib = self.lib
        pkey = lib.EVP_PKEY_new_raw_public_key_ex(None, alg.encode(), None, pk, len(pk))
        if not pkey:
            lib.ERR_clear_error()
            return False
        try:
            ctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not ctx:
                lib.ERR_clear_error()
                raise EnvironmentProblem("EVP_PKEY_CTX_new_from_pkey failed")
            try:
                params = None
                if context:
                    buf = ctypes.create_string_buffer(context, len(context))
                    arr = (_OsslParam * 2)()
                    arr[0] = _OsslParam(b"context-string", _OSSL_PARAM_OCTET_STRING,
                                        ctypes.cast(buf, ctypes.c_void_p), len(context),
                                        _OSSL_PARAM_UNMODIFIED)
                    params = ctypes.cast(arr, ctypes.c_void_p)
                if lib.EVP_PKEY_verify_message_init(ctx, self.algs[alg], params) != 1:
                    lib.ERR_clear_error()
                    raise EnvironmentProblem("EVP_PKEY_verify_message_init failed")
                ok = lib.EVP_PKEY_verify(ctx, sig, len(sig), msg, len(msg)) == 1
                lib.ERR_clear_error()
                return ok
            finally:
                lib.EVP_PKEY_CTX_free(ctx)
        finally:
            lib.EVP_PKEY_free(pkey)


# ============================================================================
# 3. State (s.3) and replay
# ============================================================================

class Account:
    __slots__ = ("id", "liquid", "bond", "nonce", "policy_version", "policy", "exit_height")

    def __init__(self, aid, policy):
        self.id = aid
        self.liquid = 0
        self.bond = 0
        self.nonce = 0
        self.policy_version = 0
        self.policy = policy
        self.exit_height = 0

    def canonical(self):
        return [self.id, str(self.liquid), str(self.bond), str(self.nonce),
                str(self.policy_version), self.policy, str(self.exit_height)]


class State:
    def __init__(self):
        self.height = 0
        self.supply = 0
        self.pool = 0
        self.accounts = {}     # id -> Account
        self.jobs = {}         # id -> dict
        self.channels = {}     # id -> dict
        self.validators = []   # [[id, weight(int), policy]] sorted by id; replaced, never mutated
        self.mode = "bootstrap"
        self.evidence = set()

    def canonical(self):
        accounts = [self.accounts[k].canonical() for k in sorted(self.accounts)]
        jobs = []
        for k in sorted(self.jobs):
            j = self.jobs[k]
            jobs.append([j["id"], j["sponsor"], j["worker"], str(j["deadline"]), str(j["reward"]),
                         str(j["match"]), j["rows"]])
        chans = []
        for k in sorted(self.channels):
            c = self.channels[k]
            chans.append([c["id"], c["A"], c["B"], str(c["deposit"]), c["policyA"], c["policyB"],
                          str(c["seq"]), str(c["balA"]), str(c["balB"]), str(c["close_height"])])
        vals = [[v[0], str(v[1]), v[2]] for v in self.validators]
        return [str(self.height), str(self.supply), str(self.pool), accounts, jobs, chans, vals,
                self.mode, sorted(self.evidence)]

    def root(self):
        return H(["state", self.canonical()])

    def validators_canonical(self):
        return [[v[0], str(v[1]), v[2]] for v in self.validators]

    def holdings(self):
        """sum(liquid+bond) + pool + job escrow (reward+match) + channel deposits."""
        t = self.pool
        for a in self.accounts.values():
            t += a.liquid + a.bond
        for j in self.jobs.values():
            t += j["reward"] + j["match"]
        for c in self.channels.values():
            t += c["deposit"]
        return t


def credit(value, amount, what):
    r = value + amount
    if r > U64_MAX:
        raise VerifyError("overflow", "%s would exceed 2^64-1" % what)
    return r


class Verifier:
    def __init__(self, export_dir, crypto, compare_states=False, progress=None):
        self.dir = export_dir
        self.crypto = crypto
        self.compare_states = compare_states
        self.progress = progress
        self.sig_cache = {}
        self.stats = {"openssl_verify_calls": 0, "cache_hits": 0,
                      "by_suite": {"1": 0, "2": 0},
                      "by_kind": {"tx": 0, "consent": 0, "channel": 0, "evidence": 0, "qc": 0}}
        self.heights = []
        self.diagnostics = []
        self.chain = None
        self.state = None
        self.hist_validators = {}   # height -> validators list of finalized state at that height
        self.tip_block_id = None

    # ---- signatures ----

    def verify_witness(self, policy, tag, obj, witness, kind, code, what):
        """Verify(policy, tag, obj, witness) over D(tag, chain, obj)."""
        check_witness_shape(policy, witness, code, what)
        msg = encode(["TVK1", tag, self.chain, obj])
        mh = hashlib.sha256(msg).digest()
        for (suite, pk), (_s, sig) in zip(policy, witness):
            alg = SUITES[suite][0]
            key = (alg, pk, mh, hashlib.sha256(sig.encode()).digest())
            ok = self.sig_cache.get(key)
            if ok is None:
                ok = self.crypto.verify(alg, bytes.fromhex(pk), bytes.fromhex(sig), msg)
                self.sig_cache[key] = ok
                self.stats["openssl_verify_calls"] += 1
                if ok:
                    self.stats["by_suite"][suite] += 1
                    self.stats["by_kind"][kind] += 1
            else:
                self.stats["cache_hits"] += 1
            if not ok:
                raise VerifyError(code, "%s: invalid suite %s (%s) signature over D(%r, chain, ...)"
                                  % (what, suite, alg, tag))

    # ---- genesis (s.3, E-08) ----

    def load_genesis(self):
        path = os.path.join(self.dir, "genesis.json")
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError as e:
            raise VerifyError("layout", "cannot read genesis.json: %s" % e, 0)
        try:
            need(raw.endswith(b"\n"), "noncanonical", "genesis.json must be E(genesis) followed by one newline")
            g = decode(raw[:-1])
            as_list(g, 3, "genesis", "genesis")
            need(g[0] == "1", "genesis", "genesis version must be \"1\"")
            label = g[1]
            need(_is_str(label) and 1 <= len(label) <= 32, "genesis", "network label must be 1..32 chars")
            need(label.startswith("test-"), "genesis", "network label %r does not begin with 'test-' (E-08)" % label)
            vals = g[2]
            need(isinstance(vals, list) and len(vals) == 4, "genesis", "genesis must list exactly four validators")
            prev = None
            keys = set()
            for i, v in enumerate(vals):
                as_list(v, 2, "genesis", "genesis validator %d" % i)
                aid = as_id(v[0], "genesis", "genesis validator %d id" % i)
                need(prev is None or aid > prev, "genesis", "genesis validators not strictly sorted by id")
                prev = aid
                pol = check_policy(v[1], "genesis", "genesis validator %d" % i)
                need(len(pol) == 2, "genesis", "genesis validator %d must have a dual policy" % i)
                for _s, pk in pol:
                    need(pk not in keys, "genesis", "public key reused across genesis identities")
                    keys.add(pk)
        except VerifyError as e:
            e.height = 0
            raise
        self.genesis = g
        self.label = label
        self.chain = H(["genesis", g])
        st = State()
        for aid, pol in vals:
            st.accounts[aid] = Account(aid, pol)
        st.validators = [[aid, 1, pol] for aid, pol in vals]
        self.state = st
        self.hist_validators[0] = st.validators
        self.tip_block_id = H(["genesis-block", self.chain])
        self.genesis_root = st.root()
        self._compare_state_file(0, st)

    # ---- block files (INTEROP s.1) ----

    def block_heights(self):
        bdir = os.path.join(self.dir, "blocks")
        if not os.path.isdir(bdir):
            return []
        hs = []
        for name in os.listdir(bdir):
            if not name.endswith(".tvk"):
                continue
            m = re.fullmatch(r"([0-9]{8})\.tvk", name)
            if not m or int(m.group(1)) == 0:
                raise VerifyError("layout", "unexpected block file name %r" % name)
            hs.append(int(m.group(1)))
        hs.sort()
        for i, h in enumerate(hs):
            if h != i + 1:
                raise VerifyError("gap", "block sequence gap: block %d missing (found %d next)" % (i + 1, h), i + 1)
        return hs

    def run(self):
        t0 = time.time()
        self.load_genesis()
        for h in self.block_heights():
            path = os.path.join(self.dir, "blocks", "%08d.tvk" % h)
            with open(path, "rb") as f:
                raw = f.read()
            try:
                self.verify_block(h, raw)
            except VerifyError as e:
                if e.height is None:
                    e.height = h
                raise
            if self.progress:
                self.progress(h)
        self.elapsed = time.time() - t0

    # ---- block verification (s.5) ----

    def verify_block(self, h, raw):
        st = self.state
        need(raw.endswith(b"\n"), "noncanonical", "block file must be E([B,QC]) followed by one newline")
        obj = decode(raw[:-1])
        as_list(obj, 2, "schema", "[B,QC]")
        B, QC = obj
        as_list(B, 2, "schema", "block B")
        header, txs = B
        as_list(header, 9, "schema", "header")
        for i, f in enumerate(header):
            need(_is_str(f), "schema", "header field %d must be a string" % i)
        need(len(encode(B)) <= MAX_BLOCK_BYTES, "block_size", "block exceeds %d bytes" % MAX_BLOCK_BYTES)
        ver, height, parent, old_root, new_root, tx_root, set_root, proposer, iss = header
        need(ver == "1", "schema", "header version must be \"1\"")
        need(as_u64(height, "height", "header height") == h, "height",
             "header height %s != expected %d" % (height, h))
        need(parent == self.tip_block_id, "parent", "header parent is not the previous block id "
             "(or H([\"genesis-block\",chain]) at height 1)")
        need(old_root == st.root(), "old_root", "header old_root != prior state root")
        as_hash(new_root, "schema", "header new_root")

        # transactions: structure, order, per-block limits
        need(isinstance(txs, list), "schema", "txs must be an array")
        need(len(txs) <= MAX_TXS, "tx_limit", "more than %d transactions" % MAX_TXS)
        parsed = []
        senders = set()
        registers = 0
        prev_txid = None
        for i, T in enumerate(txs):
            what = "tx %d" % i
            as_list(T, 3, "tx_schema", what)
            need(len(encode(T)) <= MAX_TX_BYTES, "tx_limit", "%s exceeds %d bytes" % (what, MAX_TX_BYTES))
            U = as_list(T[0], 8, "tx_schema", what + " U")
            need(U[0] == "1", "tx_schema", what + ": version must be \"1\"")
            need(_is_str(U[1]) and U[1] in TX_TYPES, "tx_schema", "%s: unknown type %r" % (what, U[1]))
            as_id(U[2], "tx_schema", what + " sender")
            for k, name in ((3, "nonce"), (4, "expiry"), (5, "policy_version"), (6, "fee")):
                as_u64(U[k], "tx_schema", "%s %s" % (what, name))
            need(isinstance(U[7], list), "tx_schema", what + ": args must be an array")
            need(isinstance(T[1], list) and isinstance(T[2], list), "tx_schema",
                 what + ": witness and extra must be arrays")
            txid = H(["tx", self.chain, U])
            need(prev_txid is None or txid > prev_txid, "tx_order",
                 "%s: transactions not sorted by txid / duplicate txid" % what)
            prev_txid = txid
            need(U[2] not in senders, "tx_dup_sender", "%s: second transaction from sender %s in one block"
                 % (what, U[2]))
            senders.add(U[2])
            if U[1] == "register":
                registers += 1
            parsed.append((txid, T))
        need(registers <= MAX_REGISTER_PER_BLOCK, "tx_limit", "more than %d registrations" % MAX_REGISTER_PER_BLOCK)
        need(tx_root == H(["txs", txs]), "tx_root", "header tx_root != H([\"txs\",txs])")
        need(set_root == H(["validators", st.validators_canonical()]), "set_root",
             "header set_root != H([\"validators\",prior validators])")
        active = st.validators
        expected_proposer = active[(h - 1) % len(active)][0]
        need(proposer == expected_proposer, "proposer",
             "header proposer %s != validators[(h-1) mod N] = %s" % (proposer, expected_proposer))
        R = issuance(h)
        need(as_u64(iss, "issuance", "header issuance") == R, "issuance",
             "header issuance %s != R(%d) = %d" % (iss, h, R))
        need(proposer in st.accounts, "proposer", "proposer has no account")

        # execute (E-01: any failing tx invalidates the block)
        fees = 0
        tx_report = []
        for i, (txid, T) in enumerate(parsed):
            try:
                fees += self.exec_tx(h, txid, T)
            except VerifyError as e:
                e.message = "tx %d (%s %s, txid %s..): %s" % (i, T[0][1], T[0][2][:16], txid[:16], e.message)
                e.args = (e.message,)
                raise
            tx_report.append({"txid": txid, "type": T[0][1], "sender": T[0][2]})

        # end of block, E-14 order
        p = st.accounts[proposer]
        p.liquid = credit(p.liquid, fees, "proposer liquid")
        epoch = None
        if h % EPOCH == 0:
            epoch = self.membership_update(h)
            epoch["released"] = self.release_exits(h)
        reward = (4 * R) // 5
        p.liquid = credit(p.liquid, reward, "proposer liquid")
        st.pool = credit(st.pool, R - reward, "pool")
        st.supply = credit(st.supply, R, "supply")
        st.height = h

        root = st.root()
        need(new_root == root, "new_root", "header new_root != recomputed state root %s.." % root[:32])
        hold = st.holdings()
        need(hold == st.supply, "supply_invariant",
             "supply %d != sum(liquid+bond)+pool+escrow+deposits = %d" % (st.supply, hold))

        block_id = H(["block", B])
        qc_round, signers = self.verify_qc(QC, h, block_id, active)

        self.hist_validators[h] = st.validators
        self.tip_block_id = block_id
        entry = {"height": h, "block_id": block_id, "proposer": proposer, "txs": tx_report,
                 "fees": fees, "issuance": R, "supply": st.supply, "pool": st.pool,
                 "state_root": root, "mode": st.mode, "qc_round": qc_round, "qc_signers": signers}
        if epoch is not None:
            entry["epoch"] = epoch
        self.heights.append(entry)
        self._compare_state_file(h, st)

    def verify_qc(self, QC, h, block_id, active):
        """QC: precommits for (h, r, block_id), sorted by validator id, unique, every
        signature valid under the set active at h, weighted 3*sum > 2*total."""
        need(isinstance(QC, list) and len(QC) >= 1, "qc_schema", "QC must be a non-empty array")
        members = {v[0]: v for v in active}
        total = sum(v[1] for v in active)
        r = None
        prev = None
        signed = 0
        for i, V in enumerate(QC):
            what = "QC vote %d" % i
            as_list(V, 6, "qc_schema", what)
            vh = as_u64(V[0], "qc_schema", what + " height")
            vr = as_u64(V[1], "qc_schema", what + " round")
            need(vh == h, "qc_mismatch", "%s: height %d != block height %d" % (what, vh, h))
            need(r is None or vr == r, "qc_mismatch", "%s: round differs from other votes" % what)
            r = vr
            need(V[2] == "precommit", "qc_mismatch", "%s: phase %r is not precommit" % (what, V[2]))
            need(V[3] == block_id, "qc_mismatch", "%s: target is not this block's id" % what)
            vid = as_id(V[4], "qc_schema", what + " validator id")
            if prev is not None:
                need(vid != prev, "qc_duplicate", "%s: duplicate signer %s" % (what, vid))
                need(vid > prev, "qc_unsorted", "%s: votes not sorted by validator id" % what)
            prev = vid
            need(vid in members, "qc_unknown_signer", "%s: %s is not in the active set at height %d"
                 % (what, vid, h))
            check_witness_shape(members[vid][2], V[5], "qc_schema", what)
            signed += members[vid][1]
        need(3 * signed > 2 * total, "qc_quorum",
             "QC weight %d of %d does not meet 3*sum > 2*total" % (signed, total))
        for i, V in enumerate(QC):
            self.verify_witness(members[V[4]][2], "vote", V[:5], V[5], "qc", "qc_signature",
                                "QC vote %d (validator %s)" % (i, V[4]))
        return r, [V[4] for V in QC]

    # ---- end-of-block (s.4 unbond, s.7, E-13, E-14) ----

    def membership_update(self, h):
        st = self.state
        cands = [a for a in st.accounts.values()
                 if a.bond >= MIN_VALIDATOR_BOND and len(a.policy) == 2 and a.exit_height == 0]
        cands.sort(key=lambda a: (-a.bond, a.id))
        cands = sorted(cands[:MAX_VALIDATORS], key=lambda a: a.id)
        total = sum(a.bond for a in cands)
        mx = max((a.bond for a in cands), default=0)
        info = {"candidates": len(cands), "candidate_weight": total}
        if len(cands) >= 4 and 3 * mx < total:
            st.validators = [[a.id, a.bond, a.policy] for a in cands]
            st.mode = "stake"
            info["transition"] = True
        else:
            info["transition"] = False
            info["stalled"] = True
            self.diagnostics.append("height %d: membership stalled (%d candidates); prior set and weights kept"
                                    % (h, len(cands)))
        return info

    def release_exits(self, h):
        st = self.state
        active = {v[0] for v in st.validators}
        released = []
        for aid in sorted(st.accounts):
            a = st.accounts[aid]
            if a.exit_height != 0 and h >= a.exit_height and aid not in active:
                a.liquid = credit(a.liquid, a.bond, "liquid")
                a.bond = 0
                a.exit_height = 0
                released.append(aid)
        return released

    # ---- transactions (s.4, s.8, s.9) ----

    def exec_tx(self, h, txid, T):
        st = self.state
        U, witness, extra = T
        _v, typ, sender, nonce_s, expiry_s, pv_s, fee_s, args = U
        nonce, expiry, pv, fee = int(nonce_s), int(expiry_s), int(pv_s), int(fee_s)
        need(h <= expiry <= h + EXPIRY_WINDOW, "tx_expiry",
             "expiry %d outside [h, h+1000] = [%d, %d]" % (expiry, h, h + EXPIRY_WINDOW))

        if typ == "register":
            as_list(args, 1, "tx_schema", "register args")
            policy = check_policy(args[0], "tx_schema", "register policy")
            need(sender not in st.accounts, "tx_rule", "register: account already exists")
            need(nonce == 0 and pv == 0, "tx_nonce", "register: nonce and policy_version must be 0")
            need(fee == 0, "tx_fee", "register: fee must be 0")
            need(extra == [], "tx_schema", "register: extra must be []")
            self.verify_witness(policy, "tx", U, witness, "tx", "tx_witness", "register witness")
            need(len(st.accounts) < LIMIT_ACCOUNTS, "tx_limit", "account limit reached")
            st.accounts[sender] = Account(sender, policy)
            return 0

        acct = st.accounts.get(sender)
        need(acct is not None, "tx_rule", "sender account does not exist")
        need(nonce == acct.nonce + 1, "tx_nonce", "nonce %d != stored nonce + 1 = %d" % (nonce, acct.nonce + 1))
        need(pv == acct.policy_version, "tx_policy_version",
             "policy_version %d != current %d" % (pv, acct.policy_version))
        need(fee == TX_FEE, "tx_fee", "fee must be exactly %d" % TX_FEE)
        if typ != "rotate":
            need(extra == [], "tx_schema", "extra must be []")
        self.verify_witness(acct.policy, "tx", U, witness, "tx", "tx_witness", "tx witness")
        need(acct.liquid >= fee, "tx_funds", "liquid %d cannot pay fee" % acct.liquid)
        acct.liquid -= fee
        getattr(self, "tx_" + typ)(h, txid, acct, args, U, extra)
        acct.nonce = nonce
        return fee

    def tx_pay(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "pay args")
        rcpt = as_id(args[0], "tx_schema", "pay recipient")
        amount = as_u64(args[1], "tx_schema", "pay amount")
        need(rcpt in st.accounts, "tx_rule", "pay: recipient does not exist")
        need(rcpt != acct.id, "tx_rule", "pay: recipient equals sender")
        need(amount > 0, "tx_rule", "pay: amount must be > 0")
        need(acct.liquid >= amount, "tx_funds", "pay: insufficient liquid")
        acct.liquid -= amount
        r = st.accounts[rcpt]
        r.liquid = credit(r.liquid, amount, "recipient liquid")

    def tx_rotate(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 1, "tx_schema", "rotate args")
        new = check_policy(args[0], "tx_schema", "rotate new policy")
        old = acct.policy
        need(acct.id not in {v[0] for v in st.validators}, "tx_rule", "rotate: sender is an active validator")
        need(acct.bond == 0, "tx_rule", "rotate: sender is bonded")
        need(acct.exit_height == 0, "tx_rule", "rotate: exit pending")
        need(not any(c["A"] == acct.id or c["B"] == acct.id for c in st.channels.values()),
             "tx_rule", "rotate: sender has an open channel")
        need(len(old) == 1, "tx_rule", "rotate: dual policy cannot be rotated (E-04)")
        if len(new) == 2:
            need(old[0] in new, "tx_rule", "rotate: new dual policy must contain the existing entry (E-04)")
        else:
            need(new[0][0] != old[0][0], "tx_rule", "rotate: single->single must change suite (E-04)")
        # E-05: extra is the new-policy witness over D("consent", chain, U)
        self.verify_witness(new, "consent", U, extra, "consent", "tx_witness", "rotate consent witness")
        acct.policy_version = credit(acct.policy_version, 1, "policy_version")
        acct.policy = new

    def tx_bond(self, h, txid, acct, args, U, extra):
        as_list(args, 1, "tx_schema", "bond args")
        amount = as_u64(args[0], "tx_schema", "bond amount")
        need(len(acct.policy) == 2, "tx_rule", "bond: requires dual policy")
        need(acct.exit_height == 0, "tx_rule", "bond: exit pending")
        need(amount > 0, "tx_rule", "bond: amount must be > 0")
        need(acct.liquid >= amount, "tx_funds", "bond: insufficient liquid")
        acct.liquid -= amount
        acct.bond = credit(acct.bond, amount, "bond")

    def tx_unbond(self, h, txid, acct, args, U, extra):
        as_list(args, 0, "tx_schema", "unbond args")
        need(acct.bond > 0, "tx_rule", "unbond: no bond")
        need(acct.exit_height == 0, "tx_rule", "unbond: exit already pending")
        acct.exit_height = h + UNBOND_DELAY

    def _vote_shape(self, v, what):
        as_list(v, 6, "tx_schema", what)
        as_u64(v[0], "tx_schema", what + " height")
        as_u64(v[1], "tx_schema", what + " round")
        need(v[2] in ("prevote", "precommit"), "tx_schema", what + ": bad phase")
        need(v[3] == "nil" or (_is_str(v[3]) and len(v[3]) == 256 and _RE_HEX.fullmatch(v[3])),
             "tx_schema", what + ": target must be a block id or nil")
        as_id(v[4], "tx_schema", what + " validator id")
        need(isinstance(v[5], list), "tx_schema", what + ": witness must be an array")

    def tx_evidence(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "evidence args")
        v1, v2 = args
        self._vote_shape(v1, "evidence vote1")
        self._vote_shape(v2, "evidence vote2")
        need(v1[0] == v2[0] and v1[1] == v2[1] and v1[2] == v2[2] and v1[4] == v2[4], "tx_rule",
             "evidence: votes differ in height/round/phase/validator")
        need(v1[3] != v2[3], "tx_rule", "evidence: votes have the same target")
        h_old = int(v1[0])
        need(h_old >= 1 and h_old < h <= h_old + EVIDENCE_WINDOW, "tx_rule",
             "evidence: need 1 <= h_old < h <= h_old+2000 (h_old=%d, h=%d)" % (h_old, h))
        hist = self.hist_validators[h_old - 1]          # E-09
        entry = next((v for v in hist if v[0] == v1[4]), None)
        need(entry is not None, "tx_rule", "evidence: %s not in the active set at height %d" % (v1[4], h_old))
        self.verify_witness(entry[2], "vote", v1[:5], v1[5], "evidence", "tx_witness", "evidence vote1")
        self.verify_witness(entry[2], "vote", v2[:5], v2[5], "evidence", "tx_witness", "evidence vote2")
        offence = H(["offence", v1[4], v1[0], v1[1], v1[2]])     # E-02
        need(offence not in st.evidence, "tx_rule", "evidence: offence already recorded")
        need(len(st.evidence) < LIMIT_EVIDENCE, "tx_limit", "evidence limit reached")
        st.evidence.add(offence)
        off = st.accounts[v1[4]]
        slash = off.bond // 2
        off.bond -= slash
        st.pool = credit(st.pool, slash, "pool")

    def tx_job_open(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 5, "tx_schema", "job_open args")
        worker = as_id(args[0], "tx_schema", "job_open worker")
        deadline = as_u64(args[1], "tx_schema", "job_open deadline")
        reward = as_u64(args[2], "tx_schema", "job_open reward")
        match = as_u64(args[3], "tx_schema", "job_open match")
        rows = args[4]
        need(worker in st.accounts, "tx_rule", "job_open: worker does not exist")
        need(worker != acct.id, "tx_rule", "job_open: worker equals sponsor")
        need(h < deadline <= h + JOB_DEADLINE_WINDOW, "tx_rule", "job_open: deadline outside (h, h+1000]")
        need(reward > 0, "tx_rule", "job_open: reward must be > 0")
        need(match <= reward, "tx_rule", "job_open: match > reward")
        need(match <= st.pool, "tx_rule", "job_open: match > pool")
        if st.mode == "stake":
            need(match == 0, "tx_rule", "job_open: match must be 0 in stake mode")
        else:
            need(match <= BOOTSTRAP_MAX_MATCH, "tx_rule", "job_open: match > 10000000 (E-03)")
        need(isinstance(rows, list) and 1 <= len(rows) <= JOB_MAX_ROWS, "tx_schema",
             "job_open: rows must have 1..4096 entries")
        prev = None
        for i, r in enumerate(rows):
            as_list(r, 2, "tx_schema", "job_open row %d" % i)
            label, value = r
            need(_is_str(label) and 1 <= len(label) <= JOB_MAX_LABEL, "tx_schema",
                 "job_open row %d: label must be 1..64 chars" % i)
            need(prev is None or label > prev, "tx_schema", "job_open: labels not strictly ascending")
            prev = label
            need(as_u64(value, "tx_schema", "job_open row value") <= JOB_MAX_VALUE, "tx_schema",
                 "job_open row %d: value > 1000000000" % i)
        need(acct.liquid >= reward, "tx_funds", "job_open: insufficient liquid for reward")
        need(len(st.jobs) < LIMIT_JOBS, "tx_limit", "open job limit reached")
        acct.liquid -= reward
        st.pool -= match
        st.jobs[txid] = {"id": txid, "sponsor": acct.id, "worker": worker, "deadline": deadline,
                         "reward": reward, "match": match, "rows": rows}

    def tx_job_claim(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "job_claim args")
        jid = as_hash(args[0], "tx_schema", "job_claim job id")
        result = args[1]
        job = st.jobs.get(jid)
        need(job is not None, "tx_rule", "job_claim: no such job")
        need(acct.id == job["worker"], "tx_rule", "job_claim: sender is not the designated worker")
        need(h <= job["deadline"], "tx_rule", "job_claim: past deadline")
        as_list(result, 4, "tx_schema", "job_claim result")   # E-12
        need(result == sum_v1(job["rows"]), "tx_rule", "job_claim: result != sum-v1(rows)")
        acct.liquid = credit(acct.liquid, job["reward"] + job["match"], "worker liquid")
        del st.jobs[jid]

    def tx_job_refund(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 1, "tx_schema", "job_refund args")
        jid = as_hash(args[0], "tx_schema", "job_refund job id")
        job = st.jobs.get(jid)
        need(job is not None, "tx_rule", "job_refund: no such job")
        need(acct.id == job["sponsor"], "tx_rule", "job_refund: sender is not the sponsor")
        need(h > job["deadline"], "tx_rule", "job_refund: deadline not passed")
        acct.liquid = credit(acct.liquid, job["reward"], "sponsor liquid")
        st.pool = credit(st.pool, job["match"], "pool")
        del st.jobs[jid]

    def tx_channel_open(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "channel_open args")
        peer = as_id(args[0], "tx_schema", "channel_open peer")
        deposit = as_u64(args[1], "tx_schema", "channel_open deposit")
        need(peer in st.accounts, "tx_rule", "channel_open: peer does not exist")
        need(peer != acct.id, "tx_rule", "channel_open: peer equals sender")
        need(deposit > 0, "tx_rule", "channel_open: deposit must be > 0")
        need(acct.liquid >= deposit, "tx_funds", "channel_open: insufficient liquid")
        need(len(st.channels) < LIMIT_CHANNELS, "tx_limit", "open channel limit reached")
        acct.liquid -= deposit
        st.channels[txid] = {"id": txid, "A": acct.id, "B": peer, "deposit": deposit,
                             "policyA": acct.policy, "policyB": st.accounts[peer].policy,
                             "seq": 0, "balA": deposit, "balB": 0, "close_height": 0}

    def _channel_args(self, acct, args, name):
        as_list(args, 3, "tx_schema", name + " args")
        cid = as_hash(args[0], "tx_schema", name + " channel id")
        ch = self.state.channels.get(cid)
        need(ch is not None, "tx_rule", name + ": no such channel")
        need(acct.id in (ch["A"], ch["B"]), "tx_rule", name + ": sender is not a channel party")
        C = as_list(args[1], 4, "tx_schema", name + " state C")
        need(C[0] == cid, "tx_rule", name + ": C id does not match channel id")
        seq = as_u64(C[1], "tx_schema", name + " C seq")
        ba = as_u64(C[2], "tx_schema", name + " C balanceA")
        bb = as_u64(C[3], "tx_schema", name + " C balanceB")
        need(ba + bb == ch["deposit"], "tx_rule", name + ": balances do not sum to deposit")
        W = args[2]
        need(isinstance(W, list), "tx_schema", name + ": W must be an array")
        return ch, C, seq, ba, bb, W

    def _joint(self, ch, C, W, name):
        need(len(W) == 2, "tx_schema", name + ": W must be [witnessA, witnessB]")
        self.verify_witness(ch["policyA"], "channel", C, W[0], "channel", "tx_witness", name + " witnessA")
        self.verify_witness(ch["policyB"], "channel", C, W[1], "channel", "tx_witness", name + " witnessB")

    def tx_channel_close(self, h, txid, acct, args, U, extra):
        ch, C, seq, ba, bb, W = self._channel_args(acct, args, "channel_close")
        need(ch["close_height"] == 0, "tx_rule", "channel_close: already closing")
        if seq == 0:
            need(acct.id == ch["A"] and ba == ch["deposit"] and bb == 0 and W == [], "tx_rule",
                 "channel_close: seq 0 only as initial refund close by A with W=[]")
        else:
            self._joint(ch, C, W, "channel_close")
        ch["seq"], ch["balA"], ch["balB"] = seq, ba, bb
        ch["close_height"] = h + CHANNEL_DISPUTE

    def tx_channel_challenge(self, h, txid, acct, args, U, extra):
        ch, C, seq, ba, bb, W = self._channel_args(acct, args, "channel_challenge")
        need(ch["close_height"] > 0, "tx_rule", "channel_challenge: channel not closing")
        need(h <= ch["close_height"], "tx_rule", "channel_challenge: dispute window over")
        need(seq >= 1 and seq > ch["seq"], "tx_rule", "channel_challenge: seq not newer than stored")
        self._joint(ch, C, W, "channel_challenge")
        ch["seq"], ch["balA"], ch["balB"] = seq, ba, bb

    def tx_channel_settle(self, h, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 1, "tx_schema", "channel_settle args")
        cid = as_hash(args[0], "tx_schema", "channel_settle channel id")
        ch = st.channels.get(cid)
        need(ch is not None, "tx_rule", "channel_settle: no such channel")
        need(acct.id in (ch["A"], ch["B"]), "tx_rule", "channel_settle: sender is not a channel party")
        need(ch["close_height"] > 0 and h > ch["close_height"], "tx_rule",
             "channel_settle: not closing or dispute window not over")
        a = st.accounts[ch["A"]]
        a.liquid = credit(a.liquid, ch["balA"], "A liquid")
        b = st.accounts[ch["B"]]
        b.liquid = credit(b.liquid, ch["balB"], "B liquid")
        del st.channels[cid]

    # ---- informative state files ----

    def _compare_state_file(self, h, st):
        if not self.compare_states:
            return
        path = os.path.join(self.dir, "states", "%08d.tvk" % h)
        if not os.path.exists(path):
            return
        with open(path, "rb") as f:
            raw = f.read()
        mine = encode(st.canonical()) + b"\n"
        if raw != mine:
            detail = "differs"
            try:
                theirs = decode(raw[:-1] if raw.endswith(b"\n") else raw)
                detail = _first_difference(st.canonical(), theirs)
            except VerifyError as e:
                detail = "undecodable: " + e.message
            self.diagnostics.append("height %d: informative states/%08d.tvk disagrees with recomputed state: %s"
                                    % (h, h, detail))


_STATE_FIELDS = ["height", "supply", "pool", "accounts", "jobs", "channels", "validators", "mode", "evidence"]


def _first_difference(a, b, path="state"):
    if isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            if i >= len(a) or i >= len(b):
                return "%s: length %d vs %d" % (path, len(a), len(b))
            if a[i] != b[i]:
                name = _STATE_FIELDS[i] if path == "state" and i < len(_STATE_FIELDS) else str(i)
                return _first_difference(a[i], b[i], "%s.%s" % (path, name))
        return "%s: equal" % path
    return "%s: ours %r vs file %r" % (path, str(a)[:80], str(b)[:80])


# ============================================================================
# 4. Self checks and CLI
# ============================================================================

VECTORS = [
    (["txs", []],
     "10129acb535a6c149bc84b42b7af0ab08c0cee11cf35859e1c0aece425fdf719664a1c4ceed0c1e432c45583673097141393c9a0e1806c8c29c3b5041c81f752"
     "66623b27f65902a1ff8c2754dae832263afad663a1d661ae5f23ffd558ab9eed26a21554dfbb0ea856ab3e8b9cf8b3bfa35b3c0f374a097dc7307d5a1adbcfec"),
    (["state", ["0", "0", "0", [], [], [], [], "bootstrap", []]],
     "97e6d594c531290e89919d0999b388dd38350d2773c8ff165a02e15b9b2236d2c1fc6d40115cd911f19e5e5254a9e5b2c8d00b800c6eb751ae715647caf753"
     "c7907f0ad35058c339d0fe5b01188823996cda67362ecbbc886d6aa7e3c4a5929afdcd117f0a464793c4a11cd0ab3182b46b9dc7c199863c1e54ac792a4a4114c5"),
]


def self_check():
    for obj, want in VECTORS:
        if H(obj) != want:
            raise EnvironmentProblem("hash vector failed for %r" % (obj,))
    if sum_v1([["a", "3"], ["b", "7"], ["c", "2"]]) != ["3", "12", "2", "7"]:
        raise EnvironmentProblem("sum-v1 vector failed")
    if issuance(1) != 200000000:
        raise EnvironmentProblem("issuance self check failed")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Independent TVK/1 (PureQoin) chain export verifier")
    ap.add_argument("export_dir", help="chain export directory (genesis.json, blocks/NNNNNNNN.tvk)")
    ap.add_argument("--quiet", action="store_true", help="omit the per-height list from the JSON report")
    ap.add_argument("--expect-root", metavar="HEX", help="require this final state root")
    ap.add_argument("--expect-tip", metavar="N", type=int, help="require this tip height")
    ap.add_argument("--expect-supply", metavar="ATOMS", type=int, help="require this final supply")
    ap.add_argument("--compare-states", action="store_true",
                    help="after recomputing each state, diff it against the informative states/*.tvk "
                         "(differences are reported as diagnostics; never used as input)")
    ap.add_argument("--progress", action="store_true", help="print progress to stderr")
    args = ap.parse_args(argv)

    try:
        self_check()
        crypto = SlhDsa()
    except EnvironmentProblem as e:
        print(json.dumps({"ok": False, "error": {"code": "environment", "message": str(e)}}, indent=1))
        return 2

    prog = (lambda h: print("verified height %d" % h, file=sys.stderr)) if args.progress else None
    v = Verifier(args.export_dir, crypto, compare_states=args.compare_states, progress=prog)
    error = None
    t0 = time.time()
    try:
        v.run()
    except VerifyError as e:
        error = e
    elapsed = time.time() - t0
    st = v.state
    summary = {
        "ok": error is None,
        "verifier": "pqn_verify.py (independent Python TVK/1 replay)",
        "openssl": crypto.version,
        "libcrypto": crypto.path,
        "chain": v.chain,
        "genesis_root": getattr(v, "genesis_root", None),
        "tip": st.height if st else None,
        "tip_block_id": v.tip_block_id if v.heights else None,
        "final_supply": st.supply if st else None,
        "final_supply_pqn": (st.supply / ATOMS_PER_PQN) if st else None,
        "final_pool": st.pool if st else None,
        "final_root": st.root() if st else None,
        "mode": st.mode if st else None,
        "validators": [[x[0], x[1]] for x in st.validators] if st else None,
        "blocks_verified": len(v.heights),
        "txs_verified": sum(len(x["txs"]) for x in v.heights),
        "signatures": {"verified": v.stats["openssl_verify_calls"],
                       "valid_by_suite": v.stats["by_suite"],
                       "valid_by_kind": v.stats["by_kind"],
                       "cache_hits": v.stats["cache_hits"]},
        "diagnostics": v.diagnostics,
        "elapsed_seconds": round(elapsed, 3),
    }
    if error is None:
        checks = []
        if args.expect_root is not None and summary["final_root"] != args.expect_root:
            checks.append("final root %s != expected %s" % (summary["final_root"], args.expect_root))
        if args.expect_tip is not None and summary["tip"] != args.expect_tip:
            checks.append("tip %s != expected %d" % (summary["tip"], args.expect_tip))
        if args.expect_supply is not None and summary["final_supply"] != args.expect_supply:
            checks.append("supply %s != expected %d" % (summary["final_supply"], args.expect_supply))
        if checks:
            error = VerifyError("expectation", "; ".join(checks), summary["tip"])
            summary["ok"] = False
    if error is not None:
        summary["error"] = error.as_dict()
    report = {"summary": summary}
    if not args.quiet:
        report["heights"] = v.heights
    json.dump(report, sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0 if error is None else 1


if __name__ == "__main__":
    sys.exit(main())
