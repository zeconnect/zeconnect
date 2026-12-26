"""Second implementation of the zeconnect access modules, written from
docs/ACCESS.md, ZIP 32 (Registered key derivation) and FIPS 204 only.
Test-only. Against core/examples/gen_access_vectors.rs output it

- builds every body of types 0x40..=0x47 from its fields and parses it back,
  byte for byte, under the rules of ACCESS §2-§7;
- decides every mutated body and must reach the core's verdict (accepted or
  refused);
- decides every generated address by the §4 rule and must reach the core's
  outcome (ok, NotShielded, WrongNetwork);
- derives each sign-in key's seed by ZIP 32 Registered KD (§5.2), generates
  the ML-DSA key from it, signs the §5.3 message with the recorded
  randomness, and must produce the same public key, signature and parts;
- recomputes ZIP 32's own Registered KD test vectors.

Primitives: BLAKE2b from hashlib; ML-DSA from dilithium-py (FIPS 204).

usage: python -I access_ref.py <access.json> <zip32-registered.json>
"""

import hashlib
import importlib.util
import json
import os
import struct
import sys

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

# python -I leaves this directory off sys.path: load connect_ref by its path
_spec = importlib.util.spec_from_file_location(
    "connect_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "connect_ref.py"))
c = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c)

# ---------------------------------------------------------------- registries (§2.1, §5.1)

ADDRESS, SIGN_IN, APP_HISTORY, FULL_HISTORY = 1 << 0, 1 << 1, 1 << 2, 1 << 4
ALGS = {1: (ML_DSA_44, 1312, 2420), 2: (ML_DSA_65, 1952, 3309), 3: (ML_DSA_87, 2592, 4627)}
SIGN_IN_CTX = b"zeconnect/v1/sign-in"                                 # §5.3
KEY_CONTEXT = b"zeconnect sign-in"                                    # §5.2
ZIP_NUMBER = 0                                                        # Open Issues: unassigned
PART_MAX = 4000                                                       # §5.1
PAGE_MAX = 60                                                         # §6
MAX_VALIDITY = 24 * 3600                                              # §5.3

# ---------------------------------------------------------------- reading


class Body:
    """Reads one body; `done()` refuses trailing bytes."""

    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        assert self.i + n <= len(self.b), "Truncated"
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.take(8))[0]

    def str16(self, lo, hi):
        n = self.u16()
        assert lo <= n <= hi, "StringLength"
        raw = self.take(n)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise AssertionError("Utf8")

    def done(self):
        assert self.i == len(self.b), "Trailing"


def str16(s, lo, hi):
    b = s.encode("utf-8")
    assert lo <= len(b) <= hi, "StringLength"
    return c.u16(len(b)) + b


# ---------------------------------------------------------------- §2 access request, grant

def access_request(request_id, modules):
    return request_id + c.u32(modules)


def parse_access_request(b):
    r = Body(b)
    out = dict(request_id=r.take(16), modules=r.u32())
    r.done()
    return out


def grant_rules(supported, granted, since):
    assert granted & ~supported == 0, "GrantedNotSupported"          # §2.2
    assert bool(granted & FULL_HISTORY) == (since != 0), "SinceRule"  # §2.2, §7


def access_grant(request_id, supported, granted, since):
    grant_rules(supported, granted, since)
    return request_id + c.u32(supported) + c.u32(granted) + c.u64(since)


def parse_access_grant(b):
    r = Body(b)
    out = dict(request_id=r.take(16), supported=r.u32(), granted=r.u32(), since=r.u64())
    r.done()
    grant_rules(out["supported"], out["granted"], out["since"])
    return out


# ---------------------------------------------------------------- §4 address

session_address_rules = c.session_address_rules


def address_answer(query_id, address, network):
    session_address_rules(address, network)
    return query_id + str16(address, 1, 512)


def parse_address_answer(b, network):
    r = Body(b)
    out = dict(query_id=r.take(16), address=r.str16(1, 512))
    r.done()
    session_address_rules(out["address"], network)
    return out


# ---------------------------------------------------------------- §5 sign-in

def sign_in_request_rules(origin, issued_at, expires, algs):
    c.shown_text_rules(origin, refusal="OriginText")                  # §5.3, CONNECT §6.2 rule 8
    c.origin_rules(origin)                                            # CONNECT §2 URL rule, an origin
    assert 8 <= len(origin.encode()) <= 256, "OriginLength"
    assert issued_at < expires <= issued_at + MAX_VALIDITY, "Validity"
    assert 1 <= len(algs) <= 8, "AlgCount"
    assert 0 not in algs and len(set(algs)) == len(algs), "AlgIds"


def sign_in_request(query_id, origin, nonce, issued_at, expires, algs):
    sign_in_request_rules(origin, issued_at, expires, algs)
    return (query_id + str16(origin, 8, 256) + nonce + c.u64(issued_at) + c.u64(expires)
            + c.u16(len(algs)) + b"".join(c.u16(a) for a in algs))


def parse_sign_in_request(b):
    r = Body(b)
    out = dict(query_id=r.take(16), origin=r.str16(8, 256), nonce=r.take(32), issued_at=r.u64(), expires=r.u64())
    n = r.u16()
    assert n <= 8, "AlgCount"
    out["algs"] = [r.u16() for _ in range(n)]
    r.done()
    sign_in_request_rules(out["origin"], out["issued_at"], out["expires"], out["algs"])
    return out


def sign_in_part_rules(status, alg, part, parts, data):
    assert 1 <= parts and part < parts and len(data) <= PART_MAX, "Part"
    if status == 0:
        assert alg != 0 and data, "PartStatus"
    else:
        assert status in (1, 2) and alg == 0 and parts == 1 and not data, "PartStatus"


def sign_in_part(query_id, status, alg, part, parts, data):
    sign_in_part_rules(status, alg, part, parts, data)
    return query_id + bytes([status]) + c.u16(alg) + bytes([part, parts]) + c.u16(len(data)) + data


def parse_sign_in_part(b):
    r = Body(b)
    out = dict(query_id=r.take(16), status=r.u8(), alg=r.u16(), part=r.u8(), parts=r.u8())
    n = r.u16()
    assert n <= PART_MAX, "Part"
    out["bytes"] = r.take(n)
    r.done()
    sign_in_part_rules(out["status"], out["alg"], out["part"], out["parts"], out["bytes"])
    return out


def sign_time_rules(expires, now):                                    # §5.3, by W's clock
    assert now <= expires, "Expired"
    assert expires - now <= MAX_VALIDITY + 300, "TooFarAhead"


class Assembly:
    """§5.1: A's side of one answer. `add` returns None until every part is
    in, then the outcome; a refused part leaves the parts kept as they were."""

    def __init__(self, req):
        self.req, self.head, self.kept = req, None, {}

    def add(self, p):
        signed, head = p["status"] == 0, (p["status"], p["alg"], p["parts"])
        if signed:
            assert p["alg"] in self.req["algs"], "AlgNotAccepted"
            assert p["alg"] in ALGS, "AlgNotImplemented"
        assert self.head in (None, head), "PartsDisagree"
        assert p["part"] not in self.kept, "PartRepeated"
        kept = {**self.kept, p["part"]: p["bytes"]}
        data = b"".join(kept[k] for k in sorted(kept))
        if signed:
            scheme, pk_len, sig_len = ALGS[p["alg"]]
            assert len(data) <= pk_len + sig_len, "AnswerLength"
        if len(kept) == p["parts"]:
            if not signed:
                return "declined" if p["status"] == 1 else "none accepted"
            assert len(data) == pk_len + sig_len, "AnswerLength"
            r, pk = self.req, data[:pk_len]
            m = statement(p["alg"], r["origin"], X(r["nonce"]), r["issued_at"], r["expires"], pk)
            assert scheme.verify(pk, m, data[pk_len:], ctx=SIGN_IN_CTX), "Signature"
            return "signed"
        self.head, self.kept = head, kept
        return None


def blake2b_512(person, data):
    return hashlib.blake2b(data, digest_size=64, person=person).digest()


def ckdh(sk, chain, i, lead, tag):                                    # ZIP 32 hardened-only CKD
    assert i >= 1 << 31, "NotHardened"
    lead_enc = b"" if lead == 0 and tag == b"" else bytes([lead])
    out = blake2b_512(b"Zcash_ExpandSeed",
                      chain + bytes([0xAC]) + sk + struct.pack("<I", i) + lead_enc + tag)
    return out[:32], out[32:]


def reg_kd(context, seed, zip_number):                                # ZIP 32 RegKD
    assert 1 <= len(context) <= 252 and 32 <= len(seed) <= 252, "RegKDInput"
    m = blake2b_512(b"ZIPRegistered_KD", bytes([len(context)]) + context + bytes([len(seed)]) + seed)
    return ckdh(m[:32], m[32:], zip_number + (1 << 31), 0, b"")


def sign_in_xi(seed, account, alg, origin):                           # §5.2
    assert account < 1 << 31, "Account"
    sk, ch = reg_kd(KEY_CONTEXT, seed, ZIP_NUMBER)
    sk, ch = ckdh(sk, ch, account + (1 << 31), 0, b"")
    xi, _ = ckdh(sk, ch, alg + (1 << 31), 0, str16(origin, 8, 256))
    return xi


def statement(alg, origin, nonce, issued_at, expires, public_key):    # §5.3 M
    return c.u16(alg) + str16(origin, 8, 256) + nonce + c.u64(issued_at) + c.u64(expires) + public_key


def m_prime(m):                                                       # FIPS 204 Algorithm 2 line 10, pure
    return b"\x00" + bytes([len(SIGN_IN_CTX)]) + SIGN_IN_CTX + m


def split_parts(query_id, alg, data):                                 # §5.1
    chunks = [data[i:i + PART_MAX] for i in range(0, len(data), PART_MAX)]
    return [sign_in_part(query_id, 0, alg, k, len(chunks), ch) for k, ch in enumerate(chunks)]


# ---------------------------------------------------------------- §6, §7 history

def history_query(query_id, cursor):
    return query_id + c.u64(cursor)


def parse_history_query(b):
    r = Body(b)
    out = dict(query_id=r.take(16), cursor=r.u64())
    r.done()
    return out


def history_rules(read, since, nxt, entries):
    assert len(entries) <= PAGE_MAX, "Page"
    assert read or (not entries and nxt == 0), "UnreadEntries"
    seen = set()
    for k, e in enumerate(entries):
        assert e["txid"] != bytes(32) and e["txid"] not in seen, "Txids"
        seen.add(e["txid"])
        assert e["state"] in (0, 1, 2), "State"
        assert (e["state"] == 0) == (e["height"] != 0), "Height"
        assert e["in_zat"] <= c.MAX_MONEY_ZAT and e["out_zat"] <= c.MAX_MONEY_ZAT, "Amount"
        assert e["time"] >= since, "Order"
        assert k == 0 or e["time"] <= entries[k - 1]["time"], "Order"


def history_answer(query_id, read, since, nxt, entries):
    history_rules(read, since, nxt, entries)
    out = query_id + bytes([0 if read else 1]) + c.u64(since) + c.u64(nxt) + c.u16(len(entries))
    for e in entries:
        out += (e["txid"] + bytes([e["state"]]) + c.u32(e["height"]) + c.u64(e["time"])
                + c.u64(e["in_zat"]) + c.u64(e["out_zat"]))
    return out


def parse_history_answer(b):
    r = Body(b)
    query_id = r.take(16)
    status = r.u8()
    assert status in (0, 1), "Status"
    since, nxt, n = r.u64(), r.u64(), r.u16()
    assert n <= PAGE_MAX, "Page"
    entries = []
    for _ in range(n):
        txid, state = r.take(32), r.u8()
        assert state in (0, 1, 2), "State"
        entries.append(dict(txid=txid, state=state, height=r.u32(), time=r.u64(), in_zat=r.u64(), out_zat=r.u64()))
    r.done()
    history_rules(status == 0, since, nxt, entries)
    return dict(query_id=query_id, read=status == 0, since=since, next=nxt, entries=entries)


# ---------------------------------------------------------------- the checks

X = bytes.fromhex


def network_of(v):
    return 0 if v["network"] == 0 else 1


def build(v):
    """The body for a vector's fields."""
    t = v["type"]
    if t == 0x40:
        return access_request(X(v["request_id"]), v["modules"])
    if t == 0x41:
        return access_grant(X(v["request_id"]), v["supported"], v["granted"], v["since"])
    if t == 0x42:
        return X(v["query_id"])
    if t == 0x43:
        return address_answer(X(v["query_id"]), v["address"], network_of(v))
    if t == 0x44:
        return sign_in_request(X(v["query_id"]), v["origin"], X(v["nonce"]), v["issued_at"], v["expires"], v["algs"])
    if t == 0x45:
        return sign_in_part(X(v["query_id"]), v["status"], v["alg"], v["part"], v["parts"], X(v["bytes"]))
    if t == 0x46:
        return history_query(X(v["query_id"]), v["cursor"])
    entries = [dict(e, txid=X(e["txid"])) for e in v["entries"]]
    return history_answer(X(v["query_id"]), v["read"], v["since"], v["next"], entries)


def parse(t, b, v):
    """Parses `b` as type `t` under the network recorded in `v`."""
    if t == 0x40:
        return parse_access_request(b)
    if t == 0x41:
        return parse_access_grant(b)
    if t == 0x42:
        r = Body(b)
        out = dict(query_id=r.take(16))
        r.done()
        return out
    if t == 0x43:
        return parse_address_answer(b, network_of(v))
    if t == 0x44:
        return parse_sign_in_request(b)
    if t == 0x45:
        return parse_sign_in_part(b)
    if t == 0x46:
        return parse_history_query(b)
    return parse_history_answer(b)


def as_vector(d):
    """Parsed fields in the vector's JSON form, for comparison."""
    out = {}
    for k, x in d.items():
        if isinstance(x, bytes):
            out[k] = x.hex()
        elif k == "entries":
            out[k] = [{kk: (vv.hex() if isinstance(vv, bytes) else vv) for kk, vv in e.items()} for e in x]
        else:
            out[k] = x
    return out


def check_bodies(bodies):
    for v in bodies:
        body = X(v["body"])
        assert build(v) == body, "type %#x: built bytes differ" % v["type"]
        got = as_vector(parse(v["type"], body, v))
        want = {k: x for k, x in v.items() if k not in ("type", "body", "network")}
        assert got == want, "type %#x: parsed %r, recorded %r" % (v["type"], got, want)
    print("access bodies: %d built and parsed byte for byte" % len(bodies))


def verdict(f):
    try:
        f()
        return "ok"
    except (AssertionError, UnicodeDecodeError) as e:
        return "refused: %s" % e


def check_mutations(muts):
    bad = []
    for m in muts:
        mine = verdict(lambda: parse(m["type"], X(m["body"]), m))
        if (mine == "ok") != (m["verdict"] == "ok"):
            bad.append((hex(m["type"]), m["body"][:80], mine, m["verdict"]))
    for b in bad[:10]:
        print("disagree", b)
    assert not bad, "mutated bodies: %d disagreements of %d" % (len(bad), len(muts))
    refused = sum(m["verdict"] != "ok" for m in muts)
    print("access mutations: %d agree (%d refused, %d accepted)" % (len(muts), refused, len(muts) - refused))


def check_addresses(addrs):
    for a in addrs:
        mine = verdict(lambda: session_address_rules(a["address"], a["network"]))
        kind = "ok" if mine == "ok" else ("WrongNetwork" if "WrongNetwork" in mine else "NotShielded")
        assert kind == a["verdict"], "address %s on network %d: %s here, %s in the core" % (
            a["address"][:24], a["network"], mine, a["verdict"])
    print("access addresses: %d outcomes agree" % len(addrs))


def check_sign_in(cases, ctx, key_ctx, zip_number):
    assert ctx.encode() == SIGN_IN_CTX and key_ctx.encode() == KEY_CONTEXT and zip_number == ZIP_NUMBER, "constants"
    for s in cases:
        alg = s["alg"]
        # §5.1: the first algorithm of `algs` this side implements
        assert alg == next(a for a in s["algs"] if a in ALGS), "chosen algorithm"
        scheme, pk_len, sig_len = ALGS[alg]
        xi = sign_in_xi(X(s["seed"]), s["account"], alg, s["origin"])
        assert xi.hex() == s["xi"], "ZIP 32 sign-in seed differs (alg %d)" % alg
        pk, sk = scheme._keygen_internal(xi)
        assert pk.hex() == s["public_key"] and len(pk) == pk_len, "public key differs (alg %d)" % alg
        m = statement(alg, s["origin"], X(s["nonce"]), s["issued_at"], s["expires"], pk)
        sig = scheme._sign_internal(sk, m_prime(m), X(s["rnd"]))
        assert sig.hex() == s["signature"] and len(sig) == sig_len, "signature differs (alg %d)" % alg
        assert scheme.verify(pk, m, sig, ctx=SIGN_IN_CTX), "signature does not verify"
        assert not scheme.verify(pk, m, sig, ctx=b""), "signature verifies without the context"
        parts = split_parts(X(s["query_id"]), alg, pk + sig)
        assert [p.hex() for p in parts] == s["parts"], "parts differ (alg %d)" % alg
        assert s["issued_at"] <= s["now"], "signed before it was issued"
        sign_time_rules(s["expires"], s["now"])
    print("sign-in: %d keys, signatures and parts recomputed (algs %s)" % (
        len(cases), sorted({s["alg"] for s in cases})))


def check_sign_times(times):
    for t in times:
        mine = verdict(lambda: sign_time_rules(t["expires"], t["now"]))
        assert (mine == "ok") == (t["verdict"] == "ok"), "sign-in ending %d s after the clock: %s here, %s in the core" % (
            t["expires"] - t["now"], mine, t["verdict"])
    refused = sum(t["verdict"] != "ok" for t in times)
    print("sign-in clocks: %d agree (%d refused)" % (len(times), refused))


def check_part_runs(runs):
    seen = {}
    for k, r in enumerate(runs):
        asm = Assembly(r)
        for n, s in enumerate(r["steps"]):
            try:
                mine = asm.add(parse_sign_in_part(X(s["part"]))) or "pending"
                why = mine
            except AssertionError as e:
                mine, why = "refused", str(e)
            assert mine == s["verdict"].split(":")[0], "part run %d (%s), step %d: %s here, %s in the core" % (
                k, r["what"], n, why, s["verdict"])
            assert sum(map(len, asm.kept.values())) == s["kept"], "part run %d (%s), step %d: bytes kept differ" % (k, r["what"], n)
            seen[why] = seen.get(why, 0) + 1
    print("sign-in part runs: %d agree; %s" % (len(runs), ", ".join("%s %d" % kv for kv in sorted(seen.items()))))
    want = {"pending", "signed", "declined", "none accepted", "AlgNotAccepted", "AlgNotImplemented", "PartsDisagree",
            "PartRepeated", "AnswerLength", "Signature"}
    assert set(seen) == want, "part runs reach %s" % sorted(set(seen) ^ want)


def check_zip32(path):
    v = json.load(open(path))["vectors"]
    for t in v:
        sk, ch = reg_kd(X(t["context_string"]), X(t["seed"]), t["zip_number"])
        for step in t["subpath"]:
            last = (sk, ch)
            sk, ch = ckdh(sk, ch, step["index"], 0, X(step["tag"]))
        assert (sk.hex(), ch.hex()) == (t["sk"], t["c"]), "ZIP 32 registered vector differs"
        if t["full_width"]:
            step = t["subpath"][-1]
            il, ir = ckdh(last[0], last[1], step["index"], 1, X(step["tag"]))
            assert (il + ir).hex() == t["full_width"], "ZIP 32 full-width vector differs"
    print("ZIP 32 registered KD: %d official vectors" % len(v))


def main():
    d = json.load(open(sys.argv[1]))
    check_zip32(sys.argv[2])
    check_bodies(d["bodies"])
    check_mutations(d["mutations"])
    check_addresses(d["addresses"])
    check_sign_in(d["sign_in"], d["sign_in_context"], d["key_context"], d["zip_number"])
    check_sign_times(d["sign_times"])
    check_part_runs(d["part_runs"])


if __name__ == "__main__":
    main()
