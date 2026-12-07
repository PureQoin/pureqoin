#!/usr/bin/env python3
"""pqn_verify.py - independent replay verifier for PureQoin TVK/2 chain exports.

Written only from docs/PROTOCOL-TVK2.md (2.0.0-rc1, sections T1..T12), its base
docs/PROTOCOL.md (TVK/1 1.0.0-rc1, normative where not replaced), DECISIONS.md
(errata readings E-01..E-19 that still apply) and docs/INTEROP.md.  No source code
of any other PureQoin client was read.

Python 3 standard library only.  SHA-512 / SHA3-512 from hashlib.  Signatures
through the system OpenSSL >= 3.5 libcrypto via ctypes: FIPS 205 SLH-DSA (suites
1, 2) and FIPS 204 ML-DSA (suites 3, 4, 5), pure interface, empty context.

TVK/2 is the only supported protocol version (TVK/1 exports are rejected at
genesis parsing; the TVK/1 verifier is in version control history).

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
import time as _time

U64_MAX = (1 << 64) - 1
ATOMS_PER_PQN = 100000000
DOMAIN = "TVK2"                     # T1
VERSION = "2"                       # T1

# ---- protocol constants ----
MAX_DEPTH = 16                      # TVK/1 s.1
MAX_STRING = 8388608                # TVK/1 s.1
MAX_BLOCK_BYTES = 33554432          # T5 (E-16: E(B))
MAX_TXS = 4096                      # T5
MAX_TX_BYTES = 524288               # T5, E(T)
MAX_SUNSET_TX_BYTES = 8388608       # T4 sunset bullet: a sunset tx may be up to 8388608 bytes
MAX_REGISTER_PER_BLOCK = 64         # T4
TX_FEE = 1000                       # TVK/1 s.4
EXPIRY_WINDOW = 1000                # TVK/1 s.4 (height based)
UNBOND_DELAY = 2000                 # TVK/1 s.4
EVIDENCE_WINDOW = 2000              # TVK/1 s.4
EPOCH = 20                          # TVK/1 s.7 devnet
MIN_VALIDATOR_BOND = 100000000      # TVK/1 s.7
MAX_VALIDATORS = 32                 # TVK/1 s.7
BOOTSTRAP_MAX_MATCH = 10000000      # TVK/1 s.8 / E-03
LIMIT_ACCOUNTS = 1000000            # TVK/1 s.3
LIMIT_JOBS = 100000
LIMIT_CHANNELS = 100000
LIMIT_EVIDENCE = 1000000
# T5 issuance
DELTA_CAP_MS = 60000
ERA_MS = 31536000000
BASE_RATE = 100000                  # atoms per ms (1 PQN/s)
TAIL_RATE = 5000                    # atoms per ms (0.05 PQN/s)
# T3 params ranges
PARAM_RANGES = (("anchor_ms", 10000, 3600000), ("dispute_ms", 10000, 86400000),
                ("verify_ms", 10000, 86400000))
# T8
JOB_DEADLINE_MS = 86400000
JOB_MAX_ROWS = 4096
JOB_MAX_VALUE = 1000000000
JOB_MAX_LABEL = 64
SAT_MAX_VARS = 100000
SAT_MAX_CLAUSES = 200000
SAT_MAX_CLAUSE_LEN = 32
SAT_MAX_LITERALS = 262144
INFER_MAX_PROMPT = 4096
INFER_MAX_TOKENS = 1024
TOKEN_LIMIT = 4294967296
PPM = 1000000
# T9
MAX_LOCKS = 64

# T2 registry: suite -> (OpenSSL algorithm name, pk bytes, sig bytes, family)
SUITES = {
    "1": ("SLH-DSA-SHA2-256f", 64, 49856, "H"),
    "2": ("SLH-DSA-SHAKE-256s", 64, 29792, "H"),
    "3": ("ML-DSA-44", 1312, 2420, "L"),
    "4": ("ML-DSA-65", 1952, 3309, "L"),
    "5": ("ML-DSA-87", 2592, 4627, "L"),
}
ALLOWED_ALGS = tuple(v[0] for v in SUITES.values())

TX_TYPES = (
    "register", "pay", "rotate", "set_recovery", "recover", "validator_keys",
    "bond", "unbond", "evidence", "sunset",
    "job_open", "job_accept", "job_claim", "job_verify", "job_refund",
    "channel_open", "channel_close", "channel_challenge", "channel_reveal", "channel_settle",
)
TXS_WITH_EXTRA = ("rotate", "set_recovery", "recover", "validator_keys")
SIG_KINDS = ("tx", "consent", "recovery", "channel", "evidence", "sunset", "anchor", "qc")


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
# 1. Canonical encoding (TVK/1 s.1, unchanged by TVK/2)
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


def sat_v1_check(nvars, clauses, assignment_hex):
    """T8 sat-v1: assignment = lowercase hex of ceil(nvars/8) bytes; variable k is
    true iff bit ((k-1) mod 8) of byte floor((k-1)/8) is 1 (bit i = value 2^i);
    unused high bits must be 0; every clause needs a satisfied literal.
    Returns None if valid, else a reason string."""
    nbytes = (nvars + 7) // 8
    if not (isinstance(assignment_hex, str) and len(assignment_hex) == 2 * nbytes
            and _RE_HEX.fullmatch(assignment_hex)):
        return "assignment must be %d-byte lowercase hex" % nbytes
    a = bytes.fromhex(assignment_hex)
    used = nvars - 8 * (nbytes - 1)          # bits used in the last byte, 1..8
    if used < 8 and a[-1] >> used:
        return "unused high bits of the last byte are not 0"
    for ci, clause in enumerate(clauses):
        ok = False
        for lit in clause:
            neg = lit[0] == "-"
            k = int(lit[1:] if neg else lit)
            val = (a[(k - 1) // 8] >> ((k - 1) % 8)) & 1
            if val != neg:          # "k" true, or "-k" false
                ok = True
                break
        if not ok:
            return "clause %d is not satisfied" % ci
    return None


def issuance(prior_time, header_time, genesis_time):
    """T5: R = min(dt, 60000) * max(5000, 100000 >> min(era, 63)),
    era = floor((prior.time - genesis_time) / 31536000000) (0 if prior < genesis)."""
    delta = min(header_time - prior_time, DELTA_CAP_MS)
    era = (prior_time - genesis_time) // ERA_MS if prior_time >= genesis_time else 0
    rate = max(TAIL_RATE, BASE_RATE >> min(era, 63))
    return delta * rate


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
    """T2: [[suite,pk],...], 1..2 entries, sorted by numeric suite, unique, known
    suites, exact key lengths; a 2-entry policy must not hold two lattice suites."""
    need(isinstance(p, list) and 1 <= len(p) <= 2, code, "%s: policy must have 1..2 entries" % what)
    prev = 0
    for e in p:
        as_list(e, 2, code, what + " entry")
        s, pk = e
        need(_is_str(s) and s in SUITES, code, "%s: unknown suite %r" % (what, s))
        need(int(s) > prev, code, "%s: suites not strictly ascending" % what)
        prev = int(s)
        as_hex(pk, SUITES[s][1], code, "%s suite %s public key" % (what, s))
    if len(p) == 2:
        need(not (SUITES[p[0][0]][3] == "L" and SUITES[p[1][0]][3] == "L"), code,
             "%s: a 2-entry policy must not contain two lattice suites" % what)
    return p


def check_hash_policy(p, code, what):
    """T2 recovery policy: a policy containing only hash-family suites (1 and/or 2)."""
    check_policy(p, code, what)
    need(all(SUITES[s][3] == "H" for s, _ in p), code,
         "%s: recovery policy may contain only hash-family suites 1/2" % what)
    return p


def check_vote_policy(p, code, what):
    """T3: vote_policy = [["5",pk]] (ML-DSA-87)."""
    check_policy(p, code, what)
    need(len(p) == 1 and p[0][0] == "5", code, "%s: vote policy must be [[\"5\",pk]]" % what)
    return p


def check_anchor_policy(p, code, what):
    """T3: anchor_policy = [["1",pk],["2",pk]] (both SLH-DSA)."""
    check_policy(p, code, what)
    need(len(p) == 2 and p[0][0] == "1" and p[1][0] == "2", code,
         "%s: anchor policy must be [[\"1\",pk],[\"2\",pk]]" % what)
    return p


def check_recovery_value(r, code, what):
    """T2: recovery = `none` or a 256-hex H value."""
    if r == "none":
        return r
    return as_hash(r, code, what)


def check_witness_shape(policy, w, code, what):
    need(isinstance(w, list) and len(w) == len(policy), code,
         "%s: witness must have exactly %d entries" % (what, len(policy)))
    for (s, _pk), e in zip(policy, w):
        as_list(e, 2, code, what + " witness entry")
        ws, sig = e
        need(ws == s, code, "%s: witness suite %r does not match policy suite %s" % (what, ws, s))
        as_hex(sig, SUITES[s][2], code, "%s suite %s signature" % (what, s))


def is_live(policy, sunset):
    """T2: a policy is live iff at least one of its suites is not in `sunset`."""
    return any(s not in sunset for s, _ in policy)


def signing_policy(vote_policy, anchor_policy, sunset):
    """T6: vote_policy if live, otherwise anchor_policy."""
    return vote_policy if is_live(vote_policy, sunset) else anchor_policy


# ============================================================================
# 2. SLH-DSA / ML-DSA through OpenSSL libcrypto (T2)
# ============================================================================

class _OsslParam(ctypes.Structure):
    _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint),
                ("data", ctypes.c_void_p), ("data_size", ctypes.c_size_t),
                ("return_size", ctypes.c_size_t)]


_OSSL_PARAM_OCTET_STRING = 5
_OSSL_PARAM_UNMODIFIED = ctypes.c_size_t(-1).value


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


class PqCrypto:
    """Minimal ctypes binding: one-shot pure SLH-DSA / ML-DSA verification through
    the EVP message-verification API, empty context."""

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
        raise EnvironmentProblem("no usable OpenSSL >= 3.5 libcrypto with SLH-DSA and ML-DSA found "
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
        """True iff `sig` is a valid pure signature by `pk` on `msg` for `alg`.
        The chain verifier always uses the empty context (T2); a non-empty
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


SlhDsa = PqCrypto   # backwards-compatible name


# ============================================================================
# 3. State (T3) and replay
# ============================================================================

class Account:
    __slots__ = ("id", "liquid", "bond", "nonce", "policy_version", "policy", "exit_height",
                 "recovery", "vkeys")

    def __init__(self, aid, policy, recovery="none", vkeys=None):
        self.id = aid
        self.liquid = 0
        self.bond = 0
        self.nonce = 0
        self.policy_version = 0
        self.policy = policy
        self.exit_height = 0
        self.recovery = recovery
        self.vkeys = vkeys if vkeys is not None else []

    def canonical(self):
        return [self.id, str(self.liquid), str(self.bond), str(self.nonce),
                str(self.policy_version), self.policy, str(self.exit_height),
                self.recovery, self.vkeys]


class Job:
    """T8 job.  task/data are kept in canonical form; parsed fields alongside."""
    __slots__ = ("id", "sponsor", "worker", "deadline", "reward", "match", "task", "status",
                 "data", "kind", "verifier", "check_ppm", "collateral", "verify_fee", "max_tokens")

    def canonical(self):
        return [self.id, self.sponsor, self.worker, str(self.deadline), str(self.reward),
                str(self.match), self.task, self.status, self.data]

    def escrow(self):
        """reward + match + verify_fee + (collateral if status != open)."""
        return (self.reward + self.match + self.verify_fee
                + (self.collateral if self.status != "open" else 0))


class Channel:
    """T9 channel."""
    __slots__ = ("id", "a", "b", "deposit", "policy_a", "policy_b", "seq", "bal_a", "bal_b",
                 "close_deadline", "locks", "revealed")

    def canonical(self):
        return [self.id, self.a, self.b, str(self.deposit), self.policy_a, self.policy_b,
                str(self.seq), str(self.bal_a), str(self.bal_b), str(self.close_deadline),
                self.locks, sorted(self.revealed)]


class State:
    def __init__(self):
        self.height = 0
        self.time = 0
        self.supply = 0
        self.pool = 0
        self.accounts = {}     # id -> Account
        self.jobs = {}         # id -> Job
        self.channels = {}     # id -> Channel
        # [[id, weight(int), vote_policy, anchor_policy]] sorted by id; replaced, never mutated
        self.validators = []
        self.mode = "bootstrap"
        self.evidence = set()
        self.sunset = set()
        self.anchor = [0, None, 0, "none"]   # last_height, last_id, pending_height, pending_id

    def canonical(self):
        accounts = [self.accounts[k].canonical() for k in sorted(self.accounts)]
        jobs = [self.jobs[k].canonical() for k in sorted(self.jobs)]
        chans = [self.channels[k].canonical() for k in sorted(self.channels)]
        a = self.anchor
        return [str(self.height), str(self.time), str(self.supply), str(self.pool), accounts, jobs,
                chans, self.validators_canonical(), self.mode, sorted(self.evidence),
                sorted(self.sunset, key=int), [str(a[0]), a[1], str(a[2]), a[3]]]

    def root(self):
        return H(["state", self.canonical()])

    def validators_canonical(self):
        return [[v[0], str(v[1]), v[2], v[3]] for v in self.validators]

    def holdings(self):
        """sum(liquid+bond) + pool + job escrow (T8) + channel deposits."""
        t = self.pool
        for a in self.accounts.values():
            t += a.liquid + a.bond
        for j in self.jobs.values():
            t += j.escrow()
        for c in self.channels.values():
            t += c.deposit
        return t

    def copy(self):
        import copy
        return copy.deepcopy(self)


def credit(value, amount, what):
    r = value + amount
    if r > U64_MAX:
        raise VerifyError("overflow", "%s would exceed 2^64-1" % what)
    return r


def debit(value, amount, code, what):
    if value < amount:
        raise VerifyError(code, "%s: insufficient (%d < %d)" % (what, value, amount))
    return value - amount


class Verifier:
    def __init__(self, export_dir, crypto, compare_states=False, progress=None):
        self.dir = export_dir
        self.crypto = crypto
        self.compare_states = compare_states
        self.progress = progress
        self.sig_cache = {}
        self.stats = {"openssl_verify_calls": 0, "cache_hits": 0,
                      "by_suite": {s: 0 for s in SUITES},
                      "by_kind": {k: 0 for k in SIG_KINDS}}
        self.heights = []
        self.diagnostics = []
        self.chain = None
        self.state = None
        self.hist_validators = {}   # height -> validators list of finalized state at that height
        self.tip_block_id = None
        self.genesis_time = None
        self.params = None

    def clone(self):
        """Independent copy of the replay position (used by the tests to build or
        try blocks without disturbing this verifier)."""
        v = Verifier(self.dir, self.crypto)
        v.sig_cache = self.sig_cache
        v.chain = self.chain
        v.genesis = getattr(self, "genesis", None)
        v.label = getattr(self, "label", None)
        v.genesis_root = getattr(self, "genesis_root", None)
        v.genesis_time = self.genesis_time
        v.params = self.params
        v.state = self.state.copy()
        v.hist_validators = dict(self.hist_validators)
        v.tip_block_id = self.tip_block_id
        v.heights = list(self.heights)
        return v

    # ---- signatures ----

    def verify_witness(self, policy, tag, obj, witness, kind, code, what, sunset=None):
        """T2 Verify(policy, tag, obj, witness) over D(tag, chain, obj): fails if the
        policy is not live, otherwise every signature is required."""
        if sunset is None:
            sunset = self.state.sunset
        need(is_live(policy, sunset), code,
             "%s: policy is not live (all its suites are sunset: %s)"
             % (what, ",".join(sorted(sunset, key=int))))
        check_witness_shape(policy, witness, code, what)
        msg = encode([DOMAIN, tag, self.chain, obj])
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

    # ---- genesis (T3, E-08) ----

    def load_genesis(self):
        path = os.path.join(self.dir, "genesis.json")
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError as e:
            raise VerifyError("layout", "cannot read genesis.json: %s" % e, 0)
        self.load_genesis_bytes(raw)

    def load_genesis_bytes(self, raw):
        try:
            need(raw.endswith(b"\n"), "noncanonical", "genesis.json must be E(genesis) followed by one newline")
            g = decode(raw[:-1])
            need(isinstance(g, list) and len(g) >= 1 and g[0] == VERSION, "genesis",
                 "genesis version must be \"2\" (this verifier supports TVK/2 only)")
            as_list(g, 5, "genesis", "genesis")
            label = g[1]
            need(_is_str(label) and 1 <= len(label) <= 32, "genesis", "network label must be 1..32 chars")
            need(label.startswith("test-"), "genesis", "network label %r does not begin with 'test-' (E-08)" % label)
            gtime = as_u64(g[2], "genesis", "genesis_time")
            params = as_list(g[3], 3, "genesis", "genesis params")
            pv = []
            for x, (name, lo, hi) in zip(params, PARAM_RANGES):
                val = as_u64(x, "genesis", "genesis " + name)
                need(lo <= val <= hi, "genesis", "genesis %s=%d outside %d..%d" % (name, val, lo, hi))
                pv.append(val)
            vals = g[4]
            need(isinstance(vals, list) and len(vals) == 4, "genesis", "genesis must list exactly four validators")
            prev = None
            keys = set()
            for i, v in enumerate(vals):
                as_list(v, 3, "genesis", "genesis validator %d" % i)
                aid = as_id(v[0], "genesis", "genesis validator %d id" % i)
                need(prev is None or aid > prev, "genesis", "genesis validators not strictly sorted by id")
                prev = aid
                check_vote_policy(v[1], "genesis", "genesis validator %d vote_policy" % i)
                check_anchor_policy(v[2], "genesis", "genesis validator %d anchor_policy" % i)
                for _s, pk in v[1] + v[2]:
                    need(pk not in keys, "genesis", "public key reused across the genesis")
                    keys.add(pk)
        except VerifyError as e:
            e.height = 0
            raise
        self.genesis = g
        self.label = label
        self.genesis_time = gtime
        self.params = {"anchor_ms": pv[0], "dispute_ms": pv[1], "verify_ms": pv[2]}
        self.chain = H(["genesis", g])
        st = State()
        st.time = gtime
        for aid, vote, anchor in vals:
            st.accounts[aid] = Account(aid, anchor, "none", [vote, anchor])
        st.validators = [[aid, 1, vote, anchor] for aid, vote, anchor in vals]
        self.tip_block_id = H(["genesis-block", self.chain])
        st.anchor = [0, self.tip_block_id, 0, "none"]
        self.state = st
        self.hist_validators[0] = st.validators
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
        t0 = _time.time()
        self.load_genesis()
        for h in self.block_heights():
            path = os.path.join(self.dir, "blocks", "%08d.tvk" % h)
            with open(path, "rb") as f:
                raw = f.read()
            self.verify_block(h, raw)
            if self.progress:
                self.progress(h)
        self.elapsed = _time.time() - t0

    # ---- block verification (T5) ----

    def verify_block(self, h, raw):
        """Verify the commit file E([B,QC]) + '\\n' for height h and advance."""
        try:
            need(raw.endswith(b"\n"), "noncanonical", "block file must be E([B,QC]) followed by one newline")
            obj = decode(raw[:-1])
            as_list(obj, 2, "schema", "[B,QC]")
            B, QC = obj
            self.apply_block(h, B, QC)
        except VerifyError as e:
            if e.height is None:
                e.height = h
            raise

    def apply_block(self, h, B, QC, check_qc=True, check_new_root=True):
        """Check B (and QC) against the current state and execute it.  On any
        failure raises VerifyError and leaves self.state possibly modified: callers
        that want to keep going after a failure must work on a clone()."""
        st = self.state
        prior_time = st.time
        prior_validators = st.validators
        prior_sunset = frozenset(st.sunset)
        prior_anchor = list(st.anchor)

        as_list(B, 3, "schema", "block B")
        header, txs, cert = B
        as_list(header, 11, "schema", "header")
        for i, f in enumerate(header):
            need(_is_str(f), "schema", "header field %d must be a string" % i)
        need(len(encode(B)) <= MAX_BLOCK_BYTES, "block_size", "block exceeds %d bytes" % MAX_BLOCK_BYTES)
        (ver, height, time_s, parent, old_root, new_root, tx_root, set_root, proposer, iss,
         anchor_root) = header
        need(ver == VERSION, "schema", "header version must be \"2\"")
        need(as_u64(height, "height", "header height") == h, "height",
             "header height %s != expected %d" % (height, h))
        btime = as_u64(time_s, "time", "header time")
        need(btime > prior_time, "time", "header time %d is not > prior time %d" % (btime, prior_time))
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
            U = as_list(T[0], 8, "tx_schema", what + " U")
            need(U[0] == VERSION, "tx_schema", what + ": version must be \"2\"")
            need(_is_str(U[1]) and U[1] in TX_TYPES, "tx_schema", "%s: unknown type %r" % (what, U[1]))
            limit = MAX_SUNSET_TX_BYTES if U[1] == "sunset" else MAX_TX_BYTES
            need(len(encode(T)) <= limit, "tx_limit", "%s exceeds %d bytes" % (what, limit))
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
        expected_proposer = prior_validators[(h - 1) % len(prior_validators)][0]
        need(proposer == expected_proposer, "proposer",
             "header proposer %s != validators[(h-1) mod N] = %s" % (proposer, expected_proposer))
        need(proposer in st.accounts, "proposer", "proposer has no account")
        need(anchor_root == H(["anchor", cert]), "anchor_root",
             "header anchor_root != H([\"anchor\",anchor_cert])")
        R = issuance(prior_time, btime, self.genesis_time)
        need(as_u64(iss, "issuance", "header issuance") == R, "issuance",
             "header issuance %s != R = %d (dt=%d ms)" % (iss, R, btime - prior_time))

        # execute (E-01: any failing tx invalidates the block)
        fees = 0
        tx_report = []
        for i, (txid, T) in enumerate(parsed):
            try:
                fees += self.exec_tx(h, btime, txid, T)
            except VerifyError as e:
                e.message = "tx %d (%s %s, txid %s..): %s" % (i, T[0][1], T[0][2][:16], txid[:16], e.message)
                e.args = (e.message,)
                raise
            tx_report.append({"txid": txid, "type": T[0][1], "sender": T[0][2]})

        # end of block, T5 order
        p = st.accounts[proposer]
        p.liquid = credit(p.liquid, fees, "proposer liquid")
        epoch = None
        if h % EPOCH == 0:
            epoch = self.membership_update(h)
            epoch["released"] = self.release_exits(h)
        job_events = self.job_time_rules(h, btime, parent)
        anchor_event = self.process_anchor(h, btime, parent, cert, prior_time, prior_validators,
                                           prior_anchor)
        reward = (4 * R) // 5
        p.liquid = credit(p.liquid, reward, "proposer liquid")
        st.pool = credit(st.pool, R - reward, "pool")
        st.supply = credit(st.supply, R, "supply")
        st.height = h
        st.time = btime

        root = st.root()
        hold = st.holdings()
        need(hold == st.supply, "supply_invariant",
             "supply %d != sum(liquid+bond)+pool+escrow+deposits = %d" % (st.supply, hold))
        if check_new_root:
            need(new_root == root, "new_root", "header new_root != recomputed state root %s.." % root[:32])

        block_id = H(["block", B])
        qc_round, signers = (None, [])
        if check_qc:
            qc_round, signers = self.verify_qc(QC, h, block_id, prior_validators, prior_sunset)

        self.hist_validators[h] = st.validators
        self.tip_block_id = block_id
        entry = {"height": h, "block_id": block_id, "time": btime, "proposer": proposer,
                 "txs": tx_report, "fees": fees, "issuance": R, "supply": st.supply, "pool": st.pool,
                 "state_root": root, "mode": st.mode, "anchored_height": st.anchor[0],
                 "qc_round": qc_round, "qc_signers": signers}
        if epoch is not None:
            entry["epoch"] = epoch
        if job_events:
            entry["jobs"] = job_events
        if anchor_event:
            entry["anchor"] = anchor_event
        self.heights.append(entry)
        self._compare_state_file(h, st)
        return root

    def _check_cert_sigs(self, sigs, members_list, tag, obj, kind, code, what):
        """Shared by `sunset` (T4) and anchor certificates (T5): list sorted by
        validator ID, unique, each [validator_id, witness] under the validator's
        anchor_policy; signers are members of `members_list`; weights satisfy Q."""
        need(isinstance(sigs, list) and len(sigs) >= 1, code, "%s: signature list must be a non-empty array"
             % what)
        members = {v[0]: v for v in members_list}
        total = sum(v[1] for v in members_list)
        prev = None
        signed = 0
        for i, e in enumerate(sigs):
            as_list(e, 2, code, "%s entry %d" % (what, i))
            vid = as_id(e[0], code, "%s entry %d validator id" % (what, i))
            need(prev is None or vid > prev, code, "%s: entries not sorted by validator id / duplicate" % what)
            prev = vid
            need(vid in members, code, "%s: %s is not a member of the validator set" % (what, vid))
            check_witness_shape(members[vid][3], e[1], code, "%s entry %d" % (what, i))
            signed += members[vid][1]
        need(3 * signed > 2 * total, code, "%s: weight %d of %d does not meet 3*sum > 2*total"
             % (what, signed, total))
        for i, (vid, wit) in enumerate(sigs):
            self.verify_witness(members[vid][3], tag, obj, wit, kind, code,
                                "%s entry %d (validator %s)" % (what, i, vid))

    def verify_qc(self, QC, h, block_id, active, sunset):
        """QC: precommits for (h, r, block_id), sorted by validator id, unique, every
        signature valid under the validator's T6 signing policy (prior state's
        sunset), weighted 3*sum > 2*total over the set active at h (E-15)."""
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
            pol = signing_policy(members[vid][2], members[vid][3], sunset)
            check_witness_shape(pol, V[5], "qc_signing_policy",
                                "%s (signing policy = %s policy)"
                                % (what, "vote" if pol is members[vid][2] else "anchor"))
            signed += members[vid][1]
        need(3 * signed > 2 * total, "qc_quorum",
             "QC weight %d of %d does not meet 3*sum > 2*total" % (signed, total))
        for i, V in enumerate(QC):
            m = members[V[4]]
            self.verify_witness(signing_policy(m[2], m[3], sunset), "vote", V[:5], V[5], "qc",
                                "qc_signature", "QC vote %d (validator %s)" % (i, V[4]), sunset=sunset)
        return r, [V[4] for V in QC]

    # ---- end-of-block (T7, TVK/1 s.4 unbond, E-13) ----

    def membership_update(self, h):
        st = self.state
        sun = st.sunset
        cands = [a for a in st.accounts.values()
                 if a.bond >= MIN_VALIDATOR_BOND and a.vkeys != [] and a.exit_height == 0
                 and is_live(a.policy, sun) and is_live(a.vkeys[1], sun)]   # T7: vote policy may be sunset
        cands.sort(key=lambda a: (-a.bond, a.id))
        cands = sorted(cands[:MAX_VALIDATORS], key=lambda a: a.id)
        total = sum(a.bond for a in cands)
        mx = max((a.bond for a in cands), default=0)
        info = {"candidates": len(cands), "candidate_weight": total}
        if len(cands) >= 4 and 3 * mx < total:
            st.validators = [[a.id, a.bond, a.vkeys[0], a.vkeys[1]] for a in cands]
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

    # ---- T8 job time rules ----

    def _job_pay_worker(self, j):
        """reward+match+collateral to the worker, verify_fee back to the sponsor."""
        st = self.state
        w = st.accounts[j.worker]
        w.liquid = credit(w.liquid, j.reward + j.match + j.collateral, "worker liquid")
        s = st.accounts[j.sponsor]
        s.liquid = credit(s.liquid, j.verify_fee, "sponsor liquid")
        del st.jobs[j.id]

    def job_time_rules(self, h, btime, parent):
        st = self.state
        events = []
        for jid in sorted(st.jobs):
            j = st.jobs[jid]
            if j.status == "claimed" and int(j.data[1]) == h - 1:
                check = int(H(["check", parent, jid])[:16], 16) % PPM
                if check >= j.check_ppm:
                    self._job_pay_worker(j)
                    events.append({"job": jid, "event": "paid_unchecked", "check": check})
                else:
                    j.status = "verifying"
                    j.data = [j.data[0], j.data[1], str(credit(btime, self.params["verify_ms"], "verify deadline"))]
                    events.append({"job": jid, "event": "verifying", "check": check})
            elif j.status == "verifying" and btime > int(j.data[2]):
                self._job_pay_worker(j)
                events.append({"job": jid, "event": "paid_verify_timeout"})
        return events

    # ---- T5 anchors ----

    def process_anchor(self, h, btime, parent, cert, prior_time, prior_validators, prior_anchor):
        st = self.state
        event = {}
        need(isinstance(cert, list), "anchor_cert", "anchor_cert must be an array")
        if cert:
            as_list(cert, 3, "anchor_cert", "anchor_cert")
            th = as_u64(cert[0], "anchor_cert", "anchor_cert target_height")
            tid = cert[1]
            need(prior_anchor[3] != "none", "anchor_cert", "anchor_cert present but no pending anchor target")
            need(th == prior_anchor[2] and tid == prior_anchor[3], "anchor_cert",
                 "anchor_cert target (%d, %s..) != pending target (%d, %s..)"
                 % (th, str(tid)[:16], prior_anchor[2], prior_anchor[3][:16]))
            self._check_cert_sigs(cert[2], prior_validators, "anchor", [cert[0], cert[1]], "anchor",
                                  "anchor_cert", "anchor_cert")
            st.anchor = [th, tid, 0, "none"]
            event["certified"] = th
        am = self.params["anchor_ms"]
        if h >= 2 and btime // am > prior_time // am:
            st.anchor = [st.anchor[0], st.anchor[1], h - 1, parent]
            event["pending"] = h - 1
        return event

    # ---- transactions (T4, T8, T9) ----

    def exec_tx(self, h, btime, txid, T):
        st = self.state
        U, witness, extra = T
        _v, typ, sender, nonce_s, expiry_s, pv_s, fee_s, args = U
        nonce, expiry, pv, fee = int(nonce_s), int(expiry_s), int(pv_s), int(fee_s)
        need(h <= expiry <= h + EXPIRY_WINDOW, "tx_expiry",
             "expiry %d outside [h, h+1000] = [%d, %d]" % (expiry, h, h + EXPIRY_WINDOW))

        if typ == "register":
            as_list(args, 2, "tx_schema", "register args")
            policy = check_policy(args[0], "tx_schema", "register policy")
            recovery = check_recovery_value(args[1], "tx_schema", "register recovery")
            need(sender not in st.accounts, "tx_rule", "register: account already exists")
            need(nonce == 0 and pv == 0, "tx_nonce", "register: nonce and policy_version must be 0")
            need(fee == 0, "tx_fee", "register: fee must be 0")
            need(extra == [], "tx_schema", "register: extra must be []")
            self.verify_witness(policy, "tx", U, witness, "tx", "tx_witness", "register witness")
            need(len(st.accounts) < LIMIT_ACCOUNTS, "tx_limit", "account limit reached")
            st.accounts[sender] = Account(sender, policy, recovery, [])
            return 0

        acct = st.accounts.get(sender)
        need(acct is not None, "tx_rule", "sender account does not exist")
        need(nonce == acct.nonce + 1, "tx_nonce", "nonce %d != stored nonce + 1 = %d" % (nonce, acct.nonce + 1))
        need(pv == acct.policy_version, "tx_policy_version",
             "policy_version %d != current %d" % (pv, acct.policy_version))
        need(fee == TX_FEE, "tx_fee", "fee must be exactly %d" % TX_FEE)
        if typ not in TXS_WITH_EXTRA:
            need(extra == [], "tx_schema", "extra must be []")
        if typ == "recover":
            # T4: the witness is verified against rpolicy (not the account policy)
            as_list(args, 2, "tx_schema", "recover args")
            rpolicy = check_hash_policy(args[0], "tx_schema", "recover rpolicy")
            need(acct.recovery != "none", "tx_rule", "recover: account has no recovery commitment")
            need(H(["recovery", rpolicy]) == acct.recovery, "tx_rule",
                 "recover: H([\"recovery\",rpolicy]) != account commitment")
            self.verify_witness(rpolicy, "tx", U, witness, "tx", "tx_witness", "recover witness (rpolicy)")
        else:
            self.verify_witness(acct.policy, "tx", U, witness, "tx", "tx_witness", "tx witness")
        acct.liquid = debit(acct.liquid, fee, "tx_funds", "fee from liquid")
        getattr(self, "tx_" + typ)(h, btime, txid, acct, args, U, extra)
        acct.nonce = nonce
        return fee

    def _in_open_channel(self, aid):
        return any(c.a == aid or c.b == aid for c in self.state.channels.values())

    def tx_pay(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "pay args")
        rcpt = as_id(args[0], "tx_schema", "pay recipient")
        amount = as_u64(args[1], "tx_schema", "pay amount")
        need(rcpt in st.accounts, "tx_rule", "pay: recipient does not exist")
        need(rcpt != acct.id, "tx_rule", "pay: recipient equals sender")
        need(amount > 0, "tx_rule", "pay: amount must be > 0")
        acct.liquid = debit(acct.liquid, amount, "tx_funds", "pay")
        r = st.accounts[rcpt]
        r.liquid = credit(r.liquid, amount, "recipient liquid")

    def tx_rotate(self, h, t, txid, acct, args, U, extra):
        as_list(args, 1, "tx_schema", "rotate args")
        new = check_policy(args[0], "tx_schema", "rotate new policy")
        need(not self._in_open_channel(acct.id), "tx_rule", "rotate: sender is a party to an open channel")
        # E-05: extra is the new-policy witness over D("consent", chain, U); Verify
        # also enforces "any live new policy".
        self.verify_witness(new, "consent", U, extra, "consent", "tx_witness", "rotate consent witness")
        acct.policy_version = credit(acct.policy_version, 1, "policy_version")
        acct.policy = new

    def tx_set_recovery(self, h, t, txid, acct, args, U, extra):
        as_list(args, 1, "tx_schema", "set_recovery args")
        new = check_recovery_value(args[0], "tx_schema", "set_recovery recovery")
        if acct.recovery == "none":
            need(extra == [], "tx_schema", "set_recovery: extra must be [] while recovery is none")
        else:
            as_list(extra, 2, "tx_schema", "set_recovery extra [rpolicy,rwitness]")
            rpolicy = check_hash_policy(extra[0], "tx_schema", "set_recovery rpolicy")
            need(H(["recovery", rpolicy]) == acct.recovery, "tx_rule",
                 "set_recovery: H([\"recovery\",rpolicy]) != current commitment")
            self.verify_witness(rpolicy, "recovery", U, extra[1], "recovery", "tx_witness",
                                "set_recovery rwitness")
        acct.recovery = new

    def tx_recover(self, h, t, txid, acct, args, U, extra):
        new = check_policy(args[1], "tx_schema", "recover new_policy")
        self.verify_witness(new, "consent", U, extra, "consent", "tx_witness", "recover consent witness")
        acct.policy = new
        acct.policy_version = credit(acct.policy_version, 1, "policy_version")

    def tx_validator_keys(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "validator_keys args")
        vote = check_vote_policy(args[0], "tx_schema", "validator_keys vote_policy")
        anchor = check_anchor_policy(args[1], "tx_schema", "validator_keys anchor_policy")
        need(acct.id not in {v[0] for v in st.validators}, "tx_rule", "validator_keys: sender is an active validator")
        need(acct.bond == 0, "tx_rule", "validator_keys: sender is bonded")
        need(acct.exit_height == 0, "tx_rule", "validator_keys: exit pending")
        as_list(extra, 2, "tx_schema", "validator_keys extra [vote_consent,anchor_consent]")
        # T4: the vote consent is checked only while the vote policy is live (current
        # sunset); while it is not live, vote_consent MUST be [] and only the anchor
        # consent must verify.
        if is_live(vote, st.sunset):
            self.verify_witness(vote, "consent", U, extra[0], "consent", "tx_witness",
                                "validator_keys vote consent")
        else:
            need(extra[0] == [], "tx_schema",
                 "validator_keys: vote_consent must be [] while the vote policy is not live")
        self.verify_witness(anchor, "consent", U, extra[1], "consent", "tx_witness", "validator_keys anchor consent")
        acct.vkeys = [vote, anchor]

    def tx_bond(self, h, t, txid, acct, args, U, extra):
        as_list(args, 1, "tx_schema", "bond args")
        amount = as_u64(args[0], "tx_schema", "bond amount")
        need(acct.vkeys != [], "tx_rule", "bond: requires validator keys (vkeys != [])")
        need(acct.exit_height == 0, "tx_rule", "bond: exit pending")
        need(amount > 0, "tx_rule", "bond: amount must be > 0")
        acct.liquid = debit(acct.liquid, amount, "tx_funds", "bond")
        acct.bond = credit(acct.bond, amount, "bond")

    def tx_unbond(self, h, t, txid, acct, args, U, extra):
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

    def tx_evidence(self, h, t, txid, acct, args, U, extra):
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
        # T4/T6: the historical validator's signing policy under the *current* sunset
        pol = signing_policy(entry[2], entry[3], st.sunset)
        self.verify_witness(pol, "vote", v1[:5], v1[5], "evidence", "tx_witness", "evidence vote1")
        self.verify_witness(pol, "vote", v2[:5], v2[5], "evidence", "tx_witness", "evidence vote2")
        offence = H(["offence", v1[4], v1[0], v1[1], v1[2]])     # E-02
        need(offence not in st.evidence, "tx_rule", "evidence: offence already recorded")
        need(len(st.evidence) < LIMIT_EVIDENCE, "tx_limit", "evidence limit reached")
        st.evidence.add(offence)
        off = st.accounts[v1[4]]
        slash = off.bond // 2
        off.bond -= slash
        st.pool = credit(st.pool, slash, "pool")

    def tx_sunset(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "sunset args")
        suite, cert = args
        need(_is_str(suite) and suite in SUITES, "tx_schema", "sunset: unknown suite %r" % (suite,))
        need(suite not in st.sunset, "tx_rule", "sunset: suite %s already sunset" % suite)
        need(not {"1", "2"} <= (st.sunset | {suite}), "tx_rule",
             "sunset: suites 1 and 2 must not both be sunset")
        self._check_cert_sigs(cert, st.validators, "sunset", [suite], "sunset", "tx_rule",
                              "sunset cert")
        st.sunset.add(suite)

    # -- T8 jobs --

    def _parse_task(self, task, worker, sponsor):
        st = self.state
        need(isinstance(task, list) and len(task) >= 1 and _is_str(task[0]), "tx_schema",
             "job_open: task must be [kind, ...]")
        kind = task[0]
        info = {"kind": kind, "verifier": None, "check_ppm": 0, "collateral": 0, "verify_fee": 0,
                "max_tokens": 0}
        if kind == "sum-v1":
            as_list(task, 2, "tx_schema", "sum-v1 task")
            rows = task[1]
            need(isinstance(rows, list) and 1 <= len(rows) <= JOB_MAX_ROWS, "tx_schema",
                 "sum-v1: rows must have 1..4096 entries")
            prev = None
            for i, r in enumerate(rows):
                as_list(r, 2, "tx_schema", "sum-v1 row %d" % i)
                label, value = r
                need(_is_str(label) and 1 <= len(label) <= JOB_MAX_LABEL, "tx_schema",
                     "sum-v1 row %d: label must be 1..64 chars" % i)
                need(prev is None or label > prev, "tx_schema", "sum-v1: labels not strictly ascending")
                prev = label
                need(as_u64(value, "tx_schema", "sum-v1 row value") <= JOB_MAX_VALUE, "tx_schema",
                     "sum-v1 row %d: value > 1000000000" % i)
        elif kind == "sat-v1":
            as_list(task, 3, "tx_schema", "sat-v1 task")
            nvars = as_u64(task[1], "tx_schema", "sat-v1 nvars")
            need(1 <= nvars <= SAT_MAX_VARS, "tx_schema", "sat-v1: nvars must be 1..100000")
            clauses = task[2]
            need(isinstance(clauses, list) and 1 <= len(clauses) <= SAT_MAX_CLAUSES, "tx_schema",
                 "sat-v1: clauses must have 1..200000 entries")
            total = 0
            for ci, c in enumerate(clauses):
                need(isinstance(c, list) and 1 <= len(c) <= SAT_MAX_CLAUSE_LEN, "tx_schema",
                     "sat-v1 clause %d: must have 1..32 literals" % ci)
                total += len(c)
                for lit in c:
                    need(_is_str(lit), "tx_schema", "sat-v1 clause %d: literal must be a string" % ci)
                    body = lit[1:] if lit.startswith("-") else lit
                    k = as_u64(body, "tx_schema", "sat-v1 clause %d literal" % ci)
                    need(1 <= k <= nvars, "tx_schema", "sat-v1 clause %d: literal %s outside 1..nvars" % (ci, lit))
            need(total <= SAT_MAX_LITERALS, "tx_schema", "sat-v1: more than 262144 literals")
        elif kind == "infer-v1":
            as_list(task, 8, "tx_schema", "infer-v1 task")
            _k, model, prompt, max_tokens, verifier, check_ppm, collateral, verify_fee = task
            as_hash(model, "tx_schema", "infer-v1 model")
            need(isinstance(prompt, list) and 1 <= len(prompt) <= INFER_MAX_PROMPT, "tx_schema",
                 "infer-v1: prompt must have 1..4096 token ids")
            for tok in prompt:
                need(as_u64(tok, "tx_schema", "infer-v1 prompt token") < TOKEN_LIMIT, "tx_schema",
                     "infer-v1: token id >= 2^32")
            mt = as_u64(max_tokens, "tx_schema", "infer-v1 max_tokens")
            need(1 <= mt <= INFER_MAX_TOKENS, "tx_schema", "infer-v1: max_tokens must be 1..1024")
            as_id(verifier, "tx_schema", "infer-v1 verifier")
            need(verifier in st.accounts, "tx_rule", "infer-v1: verifier account does not exist")
            need(verifier != worker, "tx_rule", "infer-v1: verifier equals worker")
            need(verifier != sponsor, "tx_rule", "infer-v1: verifier equals sponsor")
            ppm = as_u64(check_ppm, "tx_schema", "infer-v1 check_ppm")
            need(ppm <= PPM, "tx_schema", "infer-v1: check_ppm > 1000000")
            info.update(verifier=verifier, check_ppm=ppm, max_tokens=mt,
                        collateral=as_u64(collateral, "tx_schema", "infer-v1 collateral"),
                        verify_fee=as_u64(verify_fee, "tx_schema", "infer-v1 verify_fee"))
        else:
            raise VerifyError("tx_schema", "job_open: unknown task kind %r" % kind)
        return info

    def tx_job_open(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 5, "tx_schema", "job_open args")
        worker = as_id(args[0], "tx_schema", "job_open worker")
        deadline = as_u64(args[1], "tx_schema", "job_open deadline")
        reward = as_u64(args[2], "tx_schema", "job_open reward")
        match = as_u64(args[3], "tx_schema", "job_open match")
        need(worker in st.accounts, "tx_rule", "job_open: worker does not exist")
        need(worker != acct.id, "tx_rule", "job_open: worker equals sponsor")
        need(t < deadline <= t + JOB_DEADLINE_MS, "tx_rule",
             "job_open: deadline %d outside (time, time+86400000] = (%d, %d]" % (deadline, t, t + JOB_DEADLINE_MS))
        need(reward > 0, "tx_rule", "job_open: reward must be > 0")
        need(match <= reward, "tx_rule", "job_open: match > reward")
        need(match <= st.pool, "tx_rule", "job_open: match > pool")
        if st.mode == "stake":
            need(match == 0, "tx_rule", "job_open: match must be 0 in stake mode")
        else:
            need(match <= BOOTSTRAP_MAX_MATCH, "tx_rule", "job_open: match > 10000000 (E-03)")
        info = self._parse_task(args[4], worker, acct.id)
        need(len(st.jobs) < LIMIT_JOBS, "tx_limit", "open job limit reached")
        acct.liquid = debit(acct.liquid, reward + info["verify_fee"], "tx_funds", "job_open reward+verify_fee")
        st.pool -= match
        j = Job()
        j.id, j.sponsor, j.worker, j.deadline, j.reward, j.match = txid, acct.id, worker, deadline, reward, match
        j.task, j.status, j.data = args[4], "open", []
        for k, val in info.items():
            setattr(j, k, val)
        st.jobs[txid] = j

    def _job(self, args, n, name):
        as_list(args, n, "tx_schema", name + " args")
        jid = as_hash(args[0], "tx_schema", name + " job id")
        j = self.state.jobs.get(jid)
        need(j is not None, "tx_rule", name + ": no such job")
        return j

    def tx_job_accept(self, h, t, txid, acct, args, U, extra):
        j = self._job(args, 1, "job_accept")
        need(j.kind == "infer-v1", "tx_rule", "job_accept: only for infer-v1 jobs")
        need(acct.id == j.worker, "tx_rule", "job_accept: sender is not the designated worker")
        need(j.status == "open", "tx_rule", "job_accept: status is %s, not open" % j.status)
        need(t <= j.deadline, "tx_rule", "job_accept: past deadline")
        acct.liquid = debit(acct.liquid, j.collateral, "tx_funds", "job_accept collateral")
        j.status = "accepted"

    def tx_job_claim(self, h, t, txid, acct, args, U, extra):
        st = self.state
        j = self._job(args, 2, "job_claim")
        result = args[1]
        need(acct.id == j.worker, "tx_rule", "job_claim: sender is not the designated worker")
        need(t <= j.deadline, "tx_rule", "job_claim: past deadline")
        if j.kind == "sum-v1":
            need(j.status == "open", "tx_rule", "job_claim: status is %s, not open" % j.status)
            as_list(result, 4, "tx_schema", "job_claim sum-v1 result")   # E-12
            need(result == sum_v1(j.task[1]), "tx_rule", "job_claim: result != sum-v1(rows)")
        elif j.kind == "sat-v1":
            need(j.status == "open", "tx_rule", "job_claim: status is %s, not open" % j.status)
            why = sat_v1_check(int(j.task[1]), j.task[2], result)
            need(why is None, "tx_rule", "job_claim: sat-v1 assignment rejected: %s" % why)
        else:  # infer-v1
            need(j.status == "accepted", "tx_rule", "job_claim: status is %s, not accepted" % j.status)
            need(isinstance(result, list) and 1 <= len(result) <= j.max_tokens, "tx_schema",
                 "job_claim: infer-v1 result must be 1..max_tokens token ids")
            for tok in result:
                need(as_u64(tok, "tx_schema", "job_claim token") < TOKEN_LIMIT, "tx_schema",
                     "job_claim: token id >= 2^32")
            j.status = "claimed"
            j.data = [result, str(h)]
            return
        acct.liquid = credit(acct.liquid, j.reward + j.match, "worker liquid")
        del st.jobs[j.id]

    def tx_job_verify(self, h, t, txid, acct, args, U, extra):
        st = self.state
        j = self._job(args, 2, "job_verify")
        verdict = args[1]
        need(verdict in ("pass", "fail"), "tx_schema", "job_verify: verdict must be pass or fail")
        need(j.kind == "infer-v1" and acct.id == j.verifier, "tx_rule",
             "job_verify: sender is not the job's verifier")
        need(j.status == "verifying", "tx_rule", "job_verify: status is %s, not verifying" % j.status)
        need(t <= int(j.data[2]), "tx_rule", "job_verify: past verify deadline")
        if verdict == "pass":
            w = st.accounts[j.worker]
            w.liquid = credit(w.liquid, j.reward + j.match + j.collateral, "worker liquid")
        else:
            s = st.accounts[j.sponsor]
            s.liquid = credit(s.liquid, j.reward + j.collateral, "sponsor liquid")
            st.pool = credit(st.pool, j.match, "pool")
        acct.liquid = credit(acct.liquid, j.verify_fee, "verifier liquid")
        del st.jobs[j.id]

    def tx_job_refund(self, h, t, txid, acct, args, U, extra):
        st = self.state
        j = self._job(args, 1, "job_refund")
        need(acct.id == j.sponsor, "tx_rule", "job_refund: sender is not the sponsor")
        need(j.status in ("open", "accepted"), "tx_rule", "job_refund: status is %s" % j.status)
        need(t > j.deadline, "tx_rule", "job_refund: deadline not passed")
        back = j.reward + j.verify_fee + (j.collateral if j.status == "accepted" else 0)
        acct.liquid = credit(acct.liquid, back, "sponsor liquid")
        st.pool = credit(st.pool, j.match, "pool")
        del st.jobs[j.id]

    # -- T9 channels --

    def tx_channel_open(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 2, "tx_schema", "channel_open args")
        peer = as_id(args[0], "tx_schema", "channel_open peer")
        deposit = as_u64(args[1], "tx_schema", "channel_open deposit")
        need(peer in st.accounts, "tx_rule", "channel_open: peer does not exist")
        need(peer != acct.id, "tx_rule", "channel_open: peer equals sender")
        need(deposit > 0, "tx_rule", "channel_open: deposit must be > 0")
        need(len(st.channels) < LIMIT_CHANNELS, "tx_limit", "open channel limit reached")
        acct.liquid = debit(acct.liquid, deposit, "tx_funds", "channel_open deposit")
        c = Channel()
        c.id, c.a, c.b, c.deposit = txid, acct.id, peer, deposit
        c.policy_a, c.policy_b = acct.policy, st.accounts[peer].policy
        c.seq, c.bal_a, c.bal_b, c.close_deadline, c.locks, c.revealed = 0, deposit, 0, 0, [], set()
        st.channels[txid] = c

    def _channel(self, cid_s, name):
        cid = as_hash(cid_s, "tx_schema", name + " channel id")
        ch = self.state.channels.get(cid)
        need(ch is not None, "tx_rule", name + ": no such channel")
        return ch

    def _channel_args(self, acct, args, name):
        as_list(args, 3, "tx_schema", name + " args")
        ch = self._channel(args[0], name)
        need(acct.id in (ch.a, ch.b), "tx_rule", name + ": sender is not a channel party")
        C = as_list(args[1], 5, "tx_schema", name + " state C")
        need(C[0] == ch.id, "tx_rule", name + ": C id does not match channel id")
        seq = as_u64(C[1], "tx_schema", name + " C seq")
        ba = as_u64(C[2], "tx_schema", name + " C balance_a")
        bb = as_u64(C[3], "tx_schema", name + " C balance_b")
        locks = C[4]
        need(isinstance(locks, list) and len(locks) <= MAX_LOCKS, "tx_schema",
             name + ": locks must be an array of at most 64 entries")
        prev = None
        lsum = 0
        for i, L in enumerate(locks):
            as_list(L, 4, "tx_schema", "%s lock %d" % (name, i))
            hsh = as_hash(L[0], "tx_schema", "%s lock %d hash" % (name, i))
            need(prev is None or hsh > prev, "tx_schema", name + ": locks not sorted by hash / duplicate")
            prev = hsh
            need(L[1] in ("ab", "ba"), "tx_schema", "%s lock %d: dir must be ab or ba" % (name, i))
            amt = as_u64(L[2], "tx_schema", "%s lock %d amount" % (name, i))
            need(amt > 0, "tx_schema", "%s lock %d: amount must be > 0" % (name, i))
            as_u64(L[3], "tx_schema", "%s lock %d expiry" % (name, i))
            lsum += amt
        need(ba + bb + lsum == ch.deposit, "tx_rule",
             name + ": balance_a + balance_b + sum(lock amounts) != deposit")
        W = args[2]
        need(isinstance(W, list), "tx_schema", name + ": W must be an array")
        return ch, C, seq, ba, bb, locks, W

    def _joint(self, ch, C, W, name):
        need(len(W) == 2, "tx_schema", name + ": W must be [witnessA, witnessB]")
        self.verify_witness(ch.policy_a, "channel", C, W[0], "channel", "tx_witness", name + " witnessA")
        self.verify_witness(ch.policy_b, "channel", C, W[1], "channel", "tx_witness", name + " witnessB")

    def tx_channel_close(self, h, t, txid, acct, args, U, extra):
        ch, C, seq, ba, bb, locks, W = self._channel_args(acct, args, "channel_close")
        need(ch.close_deadline == 0, "tx_rule", "channel_close: already closing")
        if seq == 0:
            need(acct.id == ch.a and ba == ch.deposit and bb == 0 and locks == [] and W == [], "tx_rule",
                 "channel_close: seq 0 only as initial refund close by A with C=[id,0,deposit,0,[]], W=[]")
        else:
            self._joint(ch, C, W, "channel_close")
        ch.seq, ch.bal_a, ch.bal_b, ch.locks = seq, ba, bb, locks
        ch.close_deadline = credit(t, self.params["dispute_ms"], "close_deadline")

    def tx_channel_challenge(self, h, t, txid, acct, args, U, extra):
        ch, C, seq, ba, bb, locks, W = self._channel_args(acct, args, "channel_challenge")
        need(ch.close_deadline != 0, "tx_rule", "channel_challenge: channel not closing")
        need(t <= ch.close_deadline, "tx_rule", "channel_challenge: dispute window over")
        need(seq >= 1 and seq > ch.seq, "tx_rule", "channel_challenge: seq not newer than stored")
        self._joint(ch, C, W, "channel_challenge")
        ch.seq, ch.bal_a, ch.bal_b, ch.locks = seq, ba, bb, locks

    def tx_channel_reveal(self, h, t, txid, acct, args, U, extra):
        as_list(args, 2, "tx_schema", "channel_reveal args")
        ch = self._channel(args[0], "channel_reveal")
        pre = as_hex(args[1], 32, "tx_schema", "channel_reveal preimage")
        need(ch.close_deadline != 0, "tx_rule", "channel_reveal: channel is not closing")
        hsh = H(["preimage", pre])
        lock = next((L for L in ch.locks if L[0] == hsh), None)
        need(lock is not None, "tx_rule", "channel_reveal: no lock with H([\"preimage\",p])")
        need(hsh not in ch.revealed, "tx_rule", "channel_reveal: already revealed")
        need(t <= int(lock[3]), "tx_rule", "channel_reveal: lock expired (time %d > expiry %s)" % (t, lock[3]))
        ch.revealed.add(hsh)

    def tx_channel_settle(self, h, t, txid, acct, args, U, extra):
        st = self.state
        as_list(args, 1, "tx_schema", "channel_settle args")
        ch = self._channel(args[0], "channel_settle")
        need(acct.id in (ch.a, ch.b), "tx_rule", "channel_settle: sender is not a channel party")
        need(ch.close_deadline != 0 and t > ch.close_deadline, "tx_rule",
             "channel_settle: not closing or dispute window not over")
        for hsh, _d, _amt, exp in ch.locks:
            need(hsh in ch.revealed or t > int(exp), "tx_rule",
                 "channel_settle: unrevealed lock %s.. has not expired (time %d <= expiry %s)"
                 % (hsh[:16], t, exp))
        pa, pb = ch.bal_a, ch.bal_b
        for hsh, d, amt, _exp in ch.locks:
            amt = int(amt)
            to_receiver = hsh in ch.revealed
            if (d == "ab") == to_receiver:
                pb += amt
            else:
                pa += amt
        a = st.accounts[ch.a]
        a.liquid = credit(a.liquid, pa, "A liquid")
        b = st.accounts[ch.b]
        b.liquid = credit(b.liquid, pb, "B liquid")
        del st.channels[ch.id]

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
        self.states_compared = getattr(self, "states_compared", 0) + 1
        if raw != mine:
            detail = "differs"
            try:
                theirs = decode(raw[:-1] if raw.endswith(b"\n") else raw)
                detail = _first_difference(st.canonical(), theirs)
            except VerifyError as e:
                detail = "undecodable: " + e.message
            self.diagnostics.append("height %d: informative states/%08d.tvk disagrees with recomputed state: %s"
                                    % (h, h, detail))


_STATE_FIELDS = ["height", "time", "supply", "pool", "accounts", "jobs", "channels", "validators",
                 "mode", "evidence", "sunset", "anchor"]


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
    # T5: 2 s at era 0 = 2 PQN (TVK/1's nominal 2 PQN per 2-second block)
    if issuance(0, 2000, 0) != 200000000 or issuance(0, 10 ** 6, 0) != 6000000000:
        raise EnvironmentProblem("issuance self check failed")
    if sat_v1_check(3, [["1", "-2"], ["3"]], "05") is not None or sat_v1_check(3, [["2"]], "05") is None:
        raise EnvironmentProblem("sat-v1 self check failed")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Independent TVK/2 (PureQoin) chain export verifier")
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
        crypto = PqCrypto()
    except EnvironmentProblem as e:
        print(json.dumps({"ok": False, "error": {"code": "environment", "message": str(e)}}, indent=1))
        return 2

    prog = (lambda h: print("verified height %d" % h, file=sys.stderr)) if args.progress else None
    v = Verifier(args.export_dir, crypto, compare_states=args.compare_states, progress=prog)
    error = None
    t0 = _time.time()
    try:
        v.run()
    except VerifyError as e:
        error = e
    elapsed = _time.time() - t0
    st = v.state
    summary = {
        "ok": error is None,
        "verifier": "pqn_verify.py (independent Python TVK/2 replay)",
        "protocol": "TVK/2",
        "openssl": crypto.version,
        "libcrypto": crypto.path,
        "chain": v.chain,
        "genesis_root": getattr(v, "genesis_root", None),
        "tip": st.height if st else None,
        "tip_block_id": v.tip_block_id if v.heights else None,
        "time": st.time if st else None,
        "final_supply": st.supply if st else None,
        "final_supply_pqn": (st.supply / ATOMS_PER_PQN) if st else None,
        "final_pool": st.pool if st else None,
        "final_root": st.root() if st else None,
        "anchored_height": st.anchor[0] if st else None,
        "anchor": ({"last_height": st.anchor[0], "last_id": st.anchor[1],
                    "pending_height": st.anchor[2], "pending_id": st.anchor[3]} if st else None),
        "sunset": sorted(st.sunset, key=int) if st else None,
        "mode": st.mode if st else None,
        "validators": [[x[0], x[1]] for x in st.validators] if st else None,
        "accounts": len(st.accounts) if st else None,
        "open_jobs": len(st.jobs) if st else None,
        "open_channels": len(st.channels) if st else None,
        "blocks_verified": len(v.heights),
        "txs_verified": sum(len(x["txs"]) for x in v.heights),
        "signatures": {"verified": v.stats["openssl_verify_calls"],
                       "valid_by_suite": v.stats["by_suite"],
                       "valid_by_kind": v.stats["by_kind"],
                       "cache_hits": v.stats["cache_hits"]},
        "states_compared": getattr(v, "states_compared", 0),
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
