"""Second implementation of zeconnect v1, written from docs/CONNECT.md and
draft-connolly-cfrg-xwing-kem-06 only. Test-only: it recomputes every byte of
the Rust core's vectors from their recorded inputs, applies the receiver
rules of §6.2 (rules 1, 3, 6, 7 and 8) to every payment request, the §6.3 rules
to every payment result, and the §6.4 / §6.5 rules to every query and
answer, which must match the query it names. A request status query names
a request the app sent in the same session; an unknown (6) answer names
one the wallet never received (a step with "delivered": false was sealed
by the app and lost in the mailbox). A wallet that set `lifecycle` confirms
the pairing before the app asks for a payment, four bodies carry the fields
of §6.7, and a RequestWithdraw does what §6.7 says for what the wallet has
done with the request; judging `expires` against a clock is the host's part
and is not done here. Every payment request carries the
request code (§6.2.1) both sides show, recomputed here from the handshake
split; a payment request holds no more payments than a declared
max_payments (§6.1); a rekey offer sent while one is outstanding carries
the same key (§5.3), and a RekeyAccept that did not arrive is sent again,
when the offer is, with the same ctR under the offerer's epoch (§5.3).
Address decoding
follows BIP 173 / BIP 350 (Bech32, Bech32m) and ZIP 316 (F4Jumble, UA items).

Primitives: ML-KEM-768 from kyber-py (FIPS 203), X25519 and ChaCha20-Poly1305
from pyca/cryptography, SHA-256 / SHA3-256 / SHAKE256 / HMAC from hashlib.

usage: python -I connect_ref.py <vectors.json> [<xwing-draft06.json>] [<txid-order.json>]
       [<ua-revisions.json>] [<link-prefix.json>] [<offer-urls.json>]
"""

import base64
import collections
import hashlib
import hmac
import json
import re
import struct
import sys
import unicodedata
import urllib.parse

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_768

FRAME = 4096

# ---------------------------------------------------------------- primitives (§1)

def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]

def HKDF(salt, ikm, info, length):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)

def nonce(n):
    return b"\x00" * 4 + struct.pack(">Q", n)

def aead(k, n, ad, pt):
    return ChaCha20Poly1305(k).encrypt(nonce(n), pt, ad)

def aead_open(k, n, ad, ct):
    return ChaCha20Poly1305(k).decrypt(nonce(n), ct, ad)

def u16(v): return struct.pack(">H", v)
def u32(v): return struct.pack(">I", v)
def u64(v): return struct.pack(">Q", v)

# X-Wing, draft-11 §5 (draft-06 §5 is the same algorithm)
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")

def x25519(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))

def x25519_base(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def xwing_expand(sk):
    expanded = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = ML_KEM_768.key_derive(expanded[0:64])
    sk_x = expanded[64:96]
    return sk_m, sk_x, pk_m, x25519_base(sk_x)

def xwing_public(sk):
    _, _, pk_m, pk_x = xwing_expand(sk)
    return pk_m + pk_x

def xwing_combiner(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()

def xwing_encaps(pk, eseed):
    pk_m, pk_x = pk[0:1184], pk[1184:1216]
    ek_x = eseed[32:64]
    ct_x = x25519_base(ek_x)
    ss_x = x25519(ek_x, pk_x)
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[0:32])
    return xwing_combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x

def xwing_decaps(ct, sk):
    sk_m, sk_x, _, pk_x = xwing_expand(sk)
    ct_m, ct_x = ct[0:1088], ct[1088:1120]
    ss_m = ML_KEM_768.decaps(sk_m, ct_m)
    return xwing_combiner(ss_m, x25519(sk_x, ct_x), ct_x, pk_x)

# ---------------------------------------------------------------- encodings

def str8(s):
    b = s.encode("utf-8")
    assert 1 <= len(b) <= 200
    return bytes([len(b)]) + b

def str16(s, lo=0, hi=0xFFFF, what="str16"):
    b = s.encode("utf-8")
    assert lo <= len(b) <= hi, "%sLength %d" % (what, len(b))
    return u16(len(b)) + b

def block(n, body):
    assert len(body) <= n - 2
    return u16(len(body)) + body + b"\x00" * (n - 2 - len(body))

def unblock(b):
    n = struct.unpack(">H", b[:2])[0]
    assert n <= len(b) - 2 and not any(b[2 + n:]), "block padding"
    return b[2:2 + n]

PORT = re.compile(r"[0-9]{1,5}\Z")

def url_rules(url):                                                # §2 URL rule
    """https only, a non-empty host, an optional port 1..=65535, no
    userinfo, no backslash, whitespace or control character."""
    assert url.startswith("https://"), "RelayNotHttps %r" % url
    rest = url[len("https://"):]
    assert not any(c.isspace() or unicodedata.category(c) == "Cc" for c in url), "RelayControl %r" % url
    assert "\\" not in rest, "RelayBackslash %r" % url
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    assert "@" not in authority, "RelayUserinfo %r" % url
    if authority.startswith("["):
        host, close, tail = authority[1:].partition("]")
        assert close, "RelayHost %r" % url
        assert tail == "" or tail.startswith(":"), "RelayHost %r" % url
        port = tail[1:] if tail else None
    else:
        host, colon, port = authority.partition(":")
        port = port if colon else None
    assert host and "[" not in host and "]" not in host, "RelayHost %r" % url
    assert port is None or (PORT.match(port) and 1 <= int(port) <= 65535), "RelayPort %r" % url

def origin_rules(relay):                                           # §2: relay is an origin
    url_rules(relay)
    assert not any(c in relay[len("https://"):] for c in "/?#"), "RelayNotOrigin %r" % relay

def offer_bytes(psk, commit, expiry, relay, ohttp_relay, keys_hash, app_name):  # §2
    assert len(keys_hash) == 32
    origin_rules(relay)
    url_rules(ohttp_relay)
    shown_name_rules(app_name)
    return (b"\x03" + psk + commit + u64(expiry) + str8(relay) + str8(ohttp_relay)
            + keys_hash + str8(app_name))

NAME = dict(lo=1, hi=64, what="Name")                              # §6.1 str16 (1..=64)

def wallet_hello(name, network, caps, max_payments):               # §6.1
    shown_name_rules(name)
    assert network in NETWORKS, "UnknownNetwork %d" % network
    assert caps & ~(CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES | CAP_MAX_PAYMENTS | CAP_SWAPS
                    | CAP_HANDOFF_RETURN | CAP_ACCESS | CAP_VIEW_ONLY | CAP_LIFECYCLE) == 0, "UnknownCap"
    assert not caps & CAP_LIFECYCLE or caps & CAP_QUERIES, "LifecycleNeedsQueries"
    declared = bool(caps & CAP_MAX_PAYMENTS)
    assert declared == (max_payments != 0), "MaxPaymentsField"
    if not declared:
        return str16(name, **NAME) + bytes([network]) + u32(caps)
    assert caps & CAP_MULTI_RECIPIENT and 2 <= max_payments <= 0xFFFF, "MaxPaymentsRule"
    return str16(name, **NAME) + bytes([network]) + u32(caps) + u16(max_payments)

LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)\Z")
SEGMENT = re.compile(r"[A-Za-z0-9._~-]+\Z")

def link_prefix_rules(link):                          # §2.1, §6.1 return_link
    assert 11 <= len(link.encode()) <= 256, "return_link length"
    assert link.startswith("https://"), "link_prefix scheme"
    host, slash, path = link[len("https://"):].partition("/")
    assert slash, "link_prefix path"
    assert all(LABEL.match(l) for l in host.split(".")), "link_prefix host %r" % host
    assert all(SEGMENT.match(g) for g in path.split("/")), "link_prefix path %r" % path

def app_hello(name, max_zat, return_link=None, view_only=False):    # §6.1; ACCESS §3
    shown_name_rules(name)
    assert (0 if view_only else 1) <= max_zat <= MAX_MONEY_ZAT, "Amount(max_zat)"
    if return_link is None:
        return str16(name, **NAME) + u64(max_zat)
    link_prefix_rules(return_link)
    return str16(name, **NAME) + u64(max_zat) + str16(return_link)

def handoff_return(sas):                                           # §2.2
    ret = H(b"zeconnect/v1/handoff-return", sas)
    text = "zeconnect1r:" + base64.urlsafe_b64encode(ret).decode().rstrip("=")
    assert len(text) == 55
    return text

# ---------------------------------------------------------------- addresses (§6.2)

CAP_MULTI_RECIPIENT, CAP_NU63, CAP_QUERIES, CAP_MAX_PAYMENTS, CAP_SWAPS = 1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4
CAP_HANDOFF_RETURN = 1 << 5
CAP_ACCESS, CAP_VIEW_ONLY = 1 << 6, 1 << 7                          # ACCESS §1
CAP_LIFECYCLE = 1 << 8                                              # §6.7
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST, BECH32M_CONST = 1, 0x2BC830A3

def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk

def bech32_decode(s):
    """Returns (hrp, 8-bit payload, checksum constant). No length limit
    (ZIP 316). An all-uppercase string is its lowercase form (ZIP 173)."""
    assert s.isascii() and s in (s.lower(), s.upper()), "mixed case"
    s = s.lower()
    pos = s.rindex("1")
    hrp, data = s[:pos], [BECH32_CHARSET.index(c) for c in s[pos + 1:]]
    assert len(data) >= 6
    const = bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    assert const in (BECH32_CONST, BECH32M_CONST), "checksum"
    acc, bits, out = 0, 0, bytearray()
    for v in data[:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    assert bits < 5 and not (acc & ((1 << bits) - 1)), "padding"
    return hrp, bytes(out), const

def f4_h(i, u, n):
    return hashlib.blake2b(u, digest_size=n, person=b"UA_F4Jumble_H" + bytes([i, 0, 0])).digest()

def f4_g(i, u, n):
    out, j = b"", 0
    while len(out) < n:
        out += hashlib.blake2b(u, digest_size=64, person=b"UA_F4Jumble_G" + bytes([i]) + struct.pack("<H", j)).digest()
        j += 1
    return out[:n]

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def f4jumble_inv(m):
    ll = min(64, len(m) // 2)
    c, d = m[:ll], m[ll:]
    y = xor(c, f4_h(1, d, ll))
    x = xor(d, f4_g(1, y, len(d)))
    a = xor(y, f4_h(0, x, ll))
    b = xor(x, f4_g(0, a, len(d)))
    return a + b

def compact_size(b, i):
    """(value, next index). ZIP 316 lengths and typecodes are compactSize:
    the shortest form that holds the value, at most 0x02000000."""
    v = b[i]
    i += 1
    if v >= 0xFD:
        n, least = {0xFD: (2, 0xFD), 0xFE: (4, 0x10000), 0xFF: (8, 0x100000000)}[v]
        assert i + n <= len(b), "compactSize truncated"
        v = int.from_bytes(b[i:i + n], "little")
        assert v >= least, "compactSize not canonical"
        i += n
    assert v <= 0x02000000, "compactSize over 0x02000000"
    return v, i

# §6.1 network values: 0 main, 1 test, 2 regtest, and the prefixes of the
# §6.1 table. Regtest shares test's Base58Check prefixes, so an address with
# one is on both networks.
NETWORKS = (0, 1, 2)
SAPLING_HRP = {"zs": 0, "ztestsapling": 1, "zregtestsapling": 2}
TEX_HRP = {"tex": 0, "textest": 1, "texregtest": 2}
B58_PREFIX = {  # prefix -> (kind, networks, payload length)
    b"\x1c\xb8": ("transparent", (0,), 20), b"\x1c\xbd": ("transparent", (0,), 20),
    b"\x1d\x25": ("transparent", (1, 2), 20), b"\x1c\xba": ("transparent", (1, 2), 20),
    b"\x16\x9a": ("sprout", (0,), 64), b"\x16\xb6": ("sprout", (1, 2), 64),
}
# Unified Address HRP -> (network, revision, transparent receivers allowed):
# ZIP 316 revision 0, and revision 2 shielded-only (zu) and
# transparent-including (tu), as zcash_address 0.15.1 src/constants.rs
# defines them for each network.
UA_HRP = {
    "u": (0, 0, True), "utest": (1, 0, True), "uregtest": (2, 0, True),
    "zu": (0, 2, False), "zutest": (1, 2, False), "zuregtest": (2, 2, False),
    "tu": (0, 2, True), "tutest": (1, 2, True), "turegtest": (2, 2, True),
}
# ZIP 316 typecodes: receivers 0x00 P2PKH, 0x01 P2SH (20 bytes), 0x02
# Sapling, 0x03 Orchard (43 bytes); ZIP 273: 0x04 post-quantum P2SH (33
# bytes); metadata 0xC0..=0xFC, 0xE0 expiry height (4 bytes), 0xE1 expiry
# time (8 bytes), 0xE0 and up MUST-understand; data typecodes above
# 0x02000000 invalid.
RECEIVER_LEN = {0x00: 20, 0x01: 20, 0x02: 43, 0x03: 43, 0x04: 33}
METADATA_LEN = {0xE0: 4, 0xE1: 8}
TRANSPARENT = {0x00, 0x01, 0x04}
SHIELDED = {0x02, 0x03}

def ua_items(hrp, payload, revision, transparent_ok):
    """ZIP 316 container rules, with ZIP 273's for typecode 0x04. Returns the
    data typecodes; metadata items carry no receiver."""
    assert 38 <= len(payload) <= 4194368, "UA length"
    raw = f4jumble_inv(payload)
    assert raw[-16:] == hrp.encode().ljust(16, b"\x00"), "UA padding"
    body, data, prev, i = raw[:-16], [], None, 0
    while i < len(body):
        tc, i = compact_size(body, i)
        n, i = compact_size(body, i)
        assert i + n <= len(body), "UA item length"
        item, i = body[i:i + n], i + n
        assert prev is None or tc > prev, "UA typecode order or duplicate"
        if 0xC0 <= tc <= 0xFC:
            assert tc < 0xE0 or (revision == 2 and tc in METADATA_LEN), "UA metadata not understood"
            assert tc not in METADATA_LEN or len(item) == METADATA_LEN[tc], "UA metadata length"
        else:
            assert tc not in RECEIVER_LEN or len(item) == RECEIVER_LEN[tc], "UA receiver length"
            assert not (tc == 0x01 and prev == 0x00), "UA P2PKH and P2SH"
            data.append(tc)
        prev = tc
    assert data, "UA without a data item"
    data = set(data)
    assert 0x04 not in data or not data & {0x00, 0x01, 0x02}, "UA receiver beside 0x04"
    assert revision == 2 or data & SHIELDED, "UA revision 0 without a shielded receiver"
    assert transparent_ok or not data & TRANSPARENT, "UA transparent receiver under a zu HRP"
    return data

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def base58check_decode(s):
    n = 0
    for ch in s:
        n = n * 58 + BASE58.index(ch)
    raw = bytes(len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    assert len(raw) >= 4, "Base58Check length"
    assert hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:], "Base58Check checksum"
    return raw[:-4]

def decode_address(addr):
    """(kind, networks, data typecodes) of a Zcash address of any kind, from
    its exact encoding or, for the Bech32 kinds, that in all uppercase."""
    try:
        hrp, payload, const = bech32_decode(addr)
    except (AssertionError, ValueError):
        raw = base58check_decode(addr)
        kind, networks, length = B58_PREFIX[raw[:2]]
        assert len(raw) == 2 + length, "%s length" % kind
        return kind, networks, set()
    if hrp in UA_HRP:
        net, revision, transparent_ok = UA_HRP[hrp]
        assert const == BECH32M_CONST, "UA checksum"
        return "unified", (net,), ua_items(hrp, payload, revision, transparent_ok)
    if hrp in SAPLING_HRP:
        assert const == BECH32_CONST and len(payload) == 43, "sapling encoding"
        return "sapling", (SAPLING_HRP[hrp],), {0x02}
    assert const == BECH32M_CONST and len(payload) == 20, "tex encoding"
    return "tex", (TEX_HRP[hrp],), set()

def address_on(addr, network):
    """§6.1: decode_address, the address decoded in full (NotShielded for one
    that does not decode) before its network is compared (WrongNetwork)."""
    try:
        kind, networks, typecodes = decode_address(addr)
    except (AssertionError, ValueError, IndexError, KeyError) as e:
        raise AssertionError("NotShielded: %s" % e)
    assert network in networks, "WrongNetwork"
    return kind, typecodes

def payee_rules(addr, network):
    """§6.2 rules 1 and 2: for `network`, a Unified Address with an Orchard
    receiver ("orchard") or a P2PKH or P2SH address ("transparent")."""
    kind, typecodes = address_on(addr, network)
    if kind == "transparent":
        return "transparent"
    assert kind == "unified" and 0x03 in typecodes, "NotShielded: %s" % addr
    return "orchard"

def session_address_rules(addr, network):
    """ACCESS §4: exactly the encoding, which is lowercase, of a Unified
    Address for `network` with an Orchard receiver and no transparent one.
    Raises with NotShielded or WrongNetwork."""
    try:
        bech32_decode(addr)
    except (AssertionError, ValueError):
        pass                                          # Base58Check has one form
    else:
        assert addr == addr.lower(), "NotShielded: not the address's encoding"
    kind, typecodes = address_on(addr, network)
    assert not typecodes & TRANSPARENT, "NotShielded: transparent receiver"
    assert kind == "unified" and 0x03 in typecodes, "NotShielded: no Orchard receiver"

PALLAS_P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001

def orchard_receiver_valid(addr):
    """Whether the Orchard receiver of a Unified Address is one a wallet can
    pay: its pk_d, after the 11-byte diversifier, is the encoding of a
    Pallas point (y^2 = x^3 + 5) other than the identity. §6.2 leaves this
    check to the wallet; the vectors' accepted payees pass it."""
    raw = f4jumble_inv(bech32_decode(addr)[1])[:-16]
    i = 0
    while True:
        tc, i = compact_size(raw, i)
        n, i = compact_size(raw, i)
        if tc == 0x03:
            break
        i += n
    x = int.from_bytes(raw[i + 11:i + 43], "little") & ((1 << 255) - 1)
    return 0 < x < PALLAS_P and pow(x**3 + 5, (PALLAS_P - 1) // 2, PALLAS_P) == 1

def check_ua_vectors(path):
    """tests/vectors/ua-revisions.json: each address gets the outcome
    recorded for it as a payee (orchard, transparent, NotShielded or WrongNetwork), the
    encoding a request sends it in, and its outcome as a session address
    (ACCESS §4: ok, NotShielded or WrongNetwork); each of
    session_addresses the last of these."""
    v = json.load(open(path))
    def outcome(rule, a):
        try:
            return rule(a["address"], a["network"]) or "ok"
        except AssertionError as e:
            return str(e).split(":")[0]
    for a in v["addresses"]:
        got = outcome(payee_rules, a)
        assert got == a["outcome"], "UA vector %r: %s, recorded %s" % (a["name"], got, a["outcome"])
        sent = {"orchard": a["address"].lower(), "transparent": a["address"]}.get(got)
        assert sent == a["sent"], "UA vector %r sent as %s, recorded %s" % (a["name"], sent, a["sent"])
        assert got != "orchard" or orchard_receiver_valid(a["address"]), "UA vector %r: OrchardReceiver" % a["name"]
    for a in v["addresses"] + v["session_addresses"]:
        got = outcome(session_address_rules, a)
        assert got == a["session"], "session address vector %r: %s, recorded %s" % (a["name"], got, a["session"])
    return len(v["addresses"]) + len(v["session_addresses"])

# ---------------------------------------------------------------- ZIP 321 (§6.2)
#
# The grammar and semantics of ZIP 321 (zips.z.cash/zip-0321, "URI Syntax",
# "URI Semantics", "ZEC Transfer Amount", "Query Keys", "Forward
# compatibility"), with RFC 3986 percent-decoding: '+' is a literal.

MAX_URI = 3800                                       # §6.2
ALNUM = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
B64URL = ALNUM | set("-_")
QCHAR = ALNUM | set("-._~") | set("!$'()*+,;") | set(":@")
HEX = set("0123456789abcdefABCDEF")
KNOWN = ("address", "amount", "label", "memo", "message")

class Zip321(AssertionError):
    pass

def need(cond, why):
    if not cond:
        raise Zip321("ZIP321 " + why)

def qchars(v):
    """*qchar, percent-decoded to bytes."""
    i = 0
    while i < len(v):
        if v[i] == "%":
            need(len(v[i + 1:i + 3]) == 2 and set(v[i + 1:i + 3]) <= HEX, "percent escape")
            i += 3
        else:
            need(v[i] in QCHAR, "character %r" % v[i])
            i += 1
    return urllib.parse.unquote_to_bytes(v)

def split_key(k):
    """(paramname, index); index 0 for none. paramindex = "." NONZERO 0*3DIGIT."""
    name, dot, idx = k.partition(".")
    need(name[:1].isascii() and name[:1].isalpha() and all(c in ALNUM or c in "+-" for c in name), "parameter name %r" % k)
    if not dot:
        return name, 0
    need(1 <= len(idx) <= 4 and idx.isascii() and idx.isdigit() and idx[0] != "0", "paramindex %r" % k)
    return name, int(idx)

def zat_of(v):
    """amount = 1*DIGIT [ "." 1*8DIGIT ], decimal ZEC, at most 21 000 000."""
    whole, dot, frac = v.partition(".")
    need(whole.isascii() and whole.isdigit(), "amount %r" % v)
    need(not dot or (frac.isascii() and frac.isdigit() and 1 <= len(frac) <= 8), "amount %r" % v)
    zat = int(whole) * 10**8 + int(frac.ljust(8, "0") if dot else 0)
    need(zat <= MAX_MONEY_ZAT, "amount above 21 000 000 ZEC")
    return zat

def zip321_parse(uri):
    """{paramindex: {"address", "amount", "label", "message", "memo"}} of a
    ZIP 321 URI; raises Zip321 for any URI the ZIP makes invalid."""
    need(len(uri.encode("utf-8")) <= MAX_URI, "TooLarge")
    need(uri.startswith("zcash:"), "scheme")
    head, q, query = uri[6:].partition("?")
    need(head or q, "no address and no query")
    need(all(c in ALNUM for c in head), "address %r" % head)
    params = {}                                       # (name, index) -> raw value or None
    if head:
        params[("address", 0)] = head
    for p in (query.split("&") if q else []):
        # §6.2 narrows the grammar: no empty parameter, every one with "="
        need(p != "", "empty parameter")
        k, eq, v = p.partition("=")
        need(eq == "=", "%r without a value" % k)
        name, idx = split_key(k)
        need((name, idx) not in params, "duplicate %r" % k)
        if name.startswith("req-"):
            raise Zip321("ZIP321 required parameter %r not understood" % name)
        params[(name, idx)] = v
    pays = {}
    for (name, idx), v in params.items():
        pay = pays.setdefault(idx, {})
        if name not in KNOWN:
            try:                                      # otherparam: ignored once parsed
                qchars(v).decode("utf-8")
            except UnicodeDecodeError:
                raise Zip321("ZIP321 %s not UTF-8" % name)
            continue
        if name == "address":
            need(v != "" and all(c in ALNUM for c in v), "address %r" % v)
            pay["address"] = v
        elif name == "amount":
            pay["amount"] = zat_of(v)
        elif name == "memo":
            need(all(c in B64URL for c in v) and len(v) % 4 != 1, "memo %r" % v)
            m = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
            # §6.2 rule 6: the unused bits of the last character are zero
            need(base64.urlsafe_b64encode(m).decode().rstrip("=") == v, "memo pad bits")
            need(len(m) <= 512, "memo over 512 bytes")
            pay["memo"] = m
        else:
            try:
                pay[name] = qchars(v).decode("utf-8")
            except UnicodeDecodeError:
                raise Zip321("ZIP321 %s not UTF-8" % name)
    for idx, pay in pays.items():
        need("address" in pay, "parameters for index %d without an address" % idx)
        try:
            kind, _, typecodes = decode_address(pay["address"])
        except (AssertionError, ValueError, IndexError, KeyError) as e:
            raise Zip321("ZIP321 not a Zcash address: %s" % e)
        need(kind != "sprout", "Sprout recipient")
        shielded = bool(typecodes & SHIELDED)
        need(shielded or "memo" not in pay, "memo to a recipient that takes none")
        transparent_only = kind in ("transparent", "tex") or (typecodes & TRANSPARENT and not shielded)
        need(not (transparent_only and pay.get("amount") == 0), "zero amount to a transparent recipient")
    return pays

def uri_labels(uri):
    """Decoded labels in paramindex order, None where absent."""
    pays = zip321_parse(uri)
    return [pays[i].get("label") for i in sorted(pays)]

MAX_LABEL = 96
# §6.2 rule 8 as character classes: barred everywhere (Cc, separators, bidi
# controls, invisible characters), what is blank, the variation selectors
# and the bases each kind may follow
ALWAYS_BARRED = ("\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069"
                 "\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180e\u200b\u2060-\u2065\u206a-\u206f\u3164\ufeff"
                 "\uffa0\ufff0-\ufffb\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
                 "\U000e0000-\U000e00ff\U000e01f0-\U000e0fff")
BLANK = "\u0020\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u2800\u061c\u200c-\u200f"
MONGOLIAN, STANDARD, IDEOGRAPHIC = "\u180b-\u180d\u180f", "\ufe00-\ufe0f", "\U000e0100-\U000e01ef"
BARRED = re.compile(
    "[%s]" % ALWAYS_BARRED
    + "|(?<![\u1820-\u18aa])[%s]" % MONGOLIAN
    + "|(?<![#*0-9\u00a9\u00ae]|[^\x00-\u0fff%s])[%s]" % (BLANK + MONGOLIAN + STANDARD + IDEOGRAPHIC, STANDARD)
    + "|(?<![\u3400-\u4dbf\u4e00-\u9fff\ufa0e-\ufa29\U00020000-\U0003ffff])[%s]" % IDEOGRAPHIC)

def shown_text_rules(text, line_feeds=False, refusal="LabelControl"):
    """§6.2 rule 8's characters. `line_feeds`: rule 6's memo, where U+000A
    is allowed and is no base of a variation selector."""
    for m in BARRED.finditer(text):
        assert line_feeds and m.group() == "\n", "%s %#x" % (refusal, ord(m.group()))

def shown_name_rules(text):
    """§6.2 rule 8: shown_text_rules, and a text that is not empty shows
    something."""
    shown_text_rules(text)
    assert text == "" or re.search("[^%s]" % BLANK, text), "LabelBlank"

def label_rules(label):
    """§6.2 rule 8: 1..=96 bytes of UTF-8 and shown_name_rules."""
    assert 1 <= len(label.encode("utf-8")) <= MAX_LABEL, "LabelLength"
    shown_name_rules(label)

def memo_text(memo):
    """§6.2 rule 6: the text of a decoded `memo` parameter, None for no memo.
    ZIP 321 fills it with zero bytes to 512, and ZIP 302 reads the result: a
    first byte of 0xF4 or below is UTF-8 text once trailing zero bytes are
    stripped, 0xF6 then 511 zero bytes is no memo, and every other form is
    not text. The text holds rule 8's characters and U+000A, and is not
    blank."""
    assert len(memo) <= 512
    field = memo.ljust(512, b"\x00")
    if field == b"\xf6" + bytes(511):
        return None
    assert field[0] <= 0xF4, "MemoForm %#x" % field[0]
    try:
        text = field.rstrip(b"\x00").decode("utf-8")
    except UnicodeDecodeError:
        raise AssertionError("MemoUtf8")
    shown_text_rules(text, line_feeds=True, refusal="MemoControl")
    assert text == "" or re.search("[^\n%s]" % BLANK, text), "MemoBlank"
    return text or None

MAX_MONEY_ZAT = 21_000_000 * 10**8

# One checked payment: `label` is None where the URI has none, `message` also
# where it is empty (§6.2 rule 6), `memo` where memo_text finds none.
Payment = collections.namedtuple("Payment", "address zat label message memo public")

def request_rules(uri, network, caps, max_payments, max_zat):
    """Every rule of §6.2 a receiver applies to a PaymentRequest URI; the
    Payments in paramindex order, each address in its lowercase encoding."""
    pays = zip321_parse(uri)
    assert pays, "no payments"
    assert len(pays) == 1 or caps & CAP_MULTI_RECIPIENT, "MultiRecipientUnsupported"
    assert max_payments == 0 or len(pays) <= max_payments, "TooManyPayments %d > %d" % (len(pays), max_payments)
    total, out = 0, []
    for i in sorted(pays):
        p = pays[i]
        public = payee_rules(p["address"], network) == "transparent"
        assert public or caps & CAP_NU63, "OrchardNeedsNu63: %s" % p["address"]
        assert "amount" in p, "AmountMissing"
        assert p["amount"] >= 1, "AmountZero"
        if "label" in p:
            label_rules(p["label"])
        if "message" in p:
            shown_name_rules(p["message"])
        memo = memo_text(p["memo"]) if "memo" in p else None
        total += p["amount"]
        address = p["address"] if public else p["address"].lower()
        out.append(Payment(address, p["amount"], p.get("label"), p.get("message") or None, memo, public))
    assert total <= max_zat and total <= MAX_MONEY_ZAT, "AmountOverMax %d > %d" % (total, max_zat)
    return out

# ---------------------------------------------------------------- payment request body (§6.2, §6.7)

def expires_field(caps, expires):
    """`expires` of a 0x10 or 0x16 body: u64 unix seconds above 0 to a wallet
    that set `lifecycle`, nothing (None) to one that did not."""
    assert (expires is not None) == bool(caps & CAP_LIFECYCLE), "ExpiresField"
    if expires is None:
        return b""
    assert expires != 0, "ExpiresZero"
    return u64(expires)

def read_expires(body, at, caps):
    """(expires or None, next index)."""
    if not caps & CAP_LIFECYCLE:
        return None, at
    assert len(body) >= at + 8, "ExpiresField"
    expires = struct.unpack(">Q", body[at:at + 8])[0]
    assert expires != 0, "ExpiresZero"
    return expires, at + 8

def lifecycle_texts(caps, *texts):
    """The str16 fields a body ends with when W set `lifecycle`; each None
    when it did not."""
    for t in texts:
        assert (t is not None) == bool(caps & CAP_LIFECYCLE), "LifecycleField"
    return b"".join(str16(t) for t in texts if t is not None)

def read_lifecycle_texts(body, at, caps, n):
    """([text or None] * n, next index)."""
    if not caps & CAP_LIFECYCLE:
        return [None] * n, at
    out = []
    for _ in range(n):
        t, at = read_str16(body, at)
        out.append(t)
    return out, at

def payment_request(request_id, uri, caps, expires=None):
    return request_id + str16(uri, 0, MAX_URI, "Uri") + expires_field(caps, expires)

def parse_payment_request(body, caps):
    assert len(body) >= 18, "short request"
    uri, at = read_str16(body, 16)
    expires, at = read_expires(body, at, caps)
    assert at == len(body), "request length"
    return body[:16], uri, expires

def request_withdraw(request_id):                                  # §6.7
    assert len(request_id) == 16
    return request_id

def parse_request_withdraw(body, caps):
    assert caps & CAP_LIFECYCLE, "LifecycleUnsupported"
    assert len(body) == 16, "withdraw length"
    return body

def parse_pairing_confirmed(body, caps):                           # §6.7
    assert caps & CAP_LIFECYCLE, "LifecycleUnsupported"
    assert body == b"", "confirmed length"

# ---------------------------------------------------------------- payment result (§6.3)

RESULT_STATUSES = (0, 1, 2, 3)  # broadcast, declined, not built, built not sent

def result_rules(status, txid, reason):
    assert status in RESULT_STATUSES, "UnknownStatus %d" % status
    assert len(txid) == 32 and len(reason.encode("utf-8")) <= 200
    shown_text_rules(reason)
    zero = txid == bytes(32)
    if status == 0:
        assert not zero and reason == "", "BroadcastNeedsTxid"
    elif status in (1, 2):
        assert zero, "TxidWithoutTransaction"

def payment_result(request_id, status, txid, reason):
    result_rules(status, txid, reason)
    return request_id + bytes([status]) + txid + str16(reason)

def parse_payment_result(body):
    assert len(body) >= 16 + 1 + 32 + 2, "short result"
    request_id, status, txid = body[:16], body[16], body[17:49]
    n = struct.unpack(">H", body[49:51])[0]
    assert len(body) == 51 + n, "result length"
    reason = body[51:].decode("utf-8")
    result_rules(status, txid, reason)
    return request_id, status, txid, reason

# ---------------------------------------------------------------- swaps (SWAP §2)

def printable_ascii(text, lo, hi, what):
    raw = text.encode("utf-8")
    assert lo <= len(raw) <= hi and all(0x21 <= c <= 0x7E for c in raw), "Swap(%s)" % what

def read_str16(body, at):
    assert at + 2 <= len(body), "short str16"
    n = struct.unpack(">H", body[at:at + 2])[0]
    assert at + 2 + n <= len(body), "short str16"
    return body[at + 2:at + 2 + n].decode("utf-8"), at + 2 + n

# SWAP §2 rule 3, from CAIP-2, CAIP-10 and CAIP-19: a reference character is
# [-.a-zA-Z0-9] or an escape % and two upper-case hexadecimal digits.
_CAIP_REF = r"(?:[-.a-zA-Z0-9]|%[0-9A-F]{2}){1,128}"
_CAIP19_ASSET_TYPE = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}/[-a-z0-9]{3,8}:" + _CAIP_REF)
_CAIP10_ADDRESS = re.compile(_CAIP_REF)

def caip_reference_ok(ref):
    # the {1,128} above counts an escape as one; CAIP counts characters.
    # An escape stands for a byte outside [-.a-zA-Z0-9], so each identifier
    # has one spelling, and the decoded bytes are UTF-8.
    if not 1 <= len(ref) <= 128:
        return False
    out = bytearray()
    i = 0
    while i < len(ref):
        if ref[i] == "%":
            b = int(ref[i + 1:i + 3], 16)
            if re.fullmatch(r"[-.a-zA-Z0-9]", chr(b)):
                return False
            out.append(b)
            i += 3
        else:
            out += ref[i].encode("ascii")
            i += 1
    try:
        out.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True

_DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?")

def decimal_rules(text, what):
    """`owed` and `quoted`: empty, or at most 40 bytes of digits with no
    leading zero before another digit, then optionally "." and digits, not
    all of them zero."""
    if text is None or text == "":
        return
    assert len(text.encode("utf-8")) <= 40, "Swap(%s length)" % what
    assert _DECIMAL.fullmatch(text) and text.strip("0.") != "", "Swap(%s)" % what

def swap_request_rules(zat, asset, recipient, label, max_zat):
    assert 1 <= zat <= max_zat and zat <= MAX_MONEY_ZAT, "Amount(swap zat)"
    assert _CAIP19_ASSET_TYPE.fullmatch(asset) and caip_reference_ok(asset.split(":", 2)[2]), "Swap(asset)"
    assert _CAIP10_ADDRESS.fullmatch(recipient) and caip_reference_ok(recipient), "Swap(recipient)"
    if label != "":
        label_rules(label)

def swap_request(request_id, zat, asset, recipient, label, max_zat, caps, expires=None, owed=None):
    swap_request_rules(zat, asset, recipient, label, max_zat)
    decimal_rules(owed, "owed")
    return (request_id + u64(zat) + str16(asset) + str16(recipient) + str16(label)
            + expires_field(caps, expires) + lifecycle_texts(caps, owed))

def parse_swap_request(body, max_zat, caps):
    assert len(body) >= 24, "short swap request"
    request_id, zat = body[:16], struct.unpack(">Q", body[16:24])[0]
    at, fields = 24, []
    for _ in range(3):
        v, at = read_str16(body, at)
        fields.append(v)
    expires, at = read_expires(body, at, caps)
    (owed,), at = read_lifecycle_texts(body, at, caps, 1)
    assert at == len(body), "swap request length"
    swap_request_rules(zat, *fields, max_zat)
    decimal_rules(owed, "owed")
    return (request_id, zat, *fields, expires, owed)

def swap_detail_rules(provider, deposit_address, deposit_memo, reference, quoted):
    """What a built deposit is followed by."""
    printable_ascii(provider, 1, 64, "provider")
    printable_ascii(deposit_address, 1, 128, "deposit address")
    printable_ascii(deposit_memo, 0, 128, "deposit memo")
    printable_ascii(reference, 0, 128, "reference")
    decimal_rules(quoted, "quoted")

def swap_result_rules(status, txid, provider, deposit_address, deposit_memo, reference, reason, quoted):
    result_rules(status, txid, reason)
    if status in (0, 3):
        swap_detail_rules(provider, deposit_address, deposit_memo, reference, quoted)
    else:
        assert (provider, deposit_address, deposit_memo, reference, quoted or "") == ("",) * 5, "SwapDetailsWithoutDeposit"

def swap_result(request_id, status, txid, provider, deposit_address, deposit_memo, reference, reason, caps, quoted=None):
    swap_result_rules(status, txid, provider, deposit_address, deposit_memo, reference, reason, quoted)
    return (request_id + bytes([status]) + txid + str16(provider) + str16(deposit_address)
            + str16(deposit_memo) + str16(reference) + str16(reason) + lifecycle_texts(caps, quoted))

def parse_swap_result(body, caps):
    assert len(body) >= 49, "short swap result"
    request_id, status, txid = body[:16], body[16], body[17:49]
    at, fields = 49, []
    for _ in range(5):
        v, at = read_str16(body, at)
        fields.append(v)
    (quoted,), at = read_lifecycle_texts(body, at, caps, 1)
    assert at == len(body), "swap result length"
    assert len(fields[4].encode("utf-8")) <= 200, "reason length"
    swap_result_rules(status, txid, *fields, quoted)
    return (request_id, status, txid, *fields, quoted)

# ---------------------------------------------------------------- queries (§6.4, §6.5)

MAX_MONEY = 21_000_000 * 100_000_000
# One session body: FRAME - 16 (AEAD tag) - 2 (block length) - 1 (type).
MAX_BODY = FRAME - 16 - 2 - 1
TX_ENTRY = 32 + 1 + 4 + 8
# Largest n with 16 (query id) + 2 (count) + n entries inside one body.
MAX_TXIDS = (MAX_BODY - 16 - 2) // TX_ENTRY
class SentRecord:
    """A's record of the request ids it sent: every one still without a
    result (§6.2 rule 12: at most 1024, and a send past that is refused) and
    the last 1024 sent (§6.4), newest last. A RequestStatusQuery may name
    only an id in one of them."""
    CAP = 1024

    def __init__(self):
        self.pending, self.recent = [], []
        self.settled = set()        # ids with a result, or a txid from an answer

    def send(self, request_id):
        assert len(self.pending) < self.CAP, "PendingLimit"
        self.pending.append(request_id)
        self.recent.append(request_id)
        if len(self.recent) > self.CAP:
            del self.recent[0]

    def answered(self, request_id):
        assert request_id in self.pending, "UnknownRequest"
        self.pending.remove(request_id)
        self.settled.add(request_id)

    def told(self, request_id, state, txid):
        """Takes a RequestStatusAnswer; False for one A ignores: a 7 (§6.7),
        true only when W sealed it, about a request A holds a result or a
        txid for."""
        if state == 7 and request_id in self.settled:
            return False
        if txid != bytes(32):
            self.settled.add(request_id)
        return True

    def may_query(self, request_id):
        return request_id in self.pending or request_id in self.recent

    def withdraw(self, request_id):
        """§6.7: a withdrawal names a request without a result. The request
        stays pending."""
        assert request_id in self.pending, "UnknownRequest"


class WalletRequests:
    """W's record of a session's requests, 0x10 and 0x16 together: the last
    1024 ids it received or recorded as seen and which of them it never
    received (§6.2 rule 11), the pending ones (rule 12), and what a
    RequestWithdraw does to each (§6.7). A request the re-check of §6.2 drops
    is not entered: its withdrawal finds an id never received."""
    CAP = 1024

    def __init__(self):
        self.recent = []            # newest last
        self.pending = {}           # id -> "held", "signing" or "withdrawn"
        self.unseen = set()         # ids in `recent` that were never received
        self.revoked = False        # a Revoke was sent or received (§5.4)

    def record(self, request_id):
        self.recent.append(request_id)
        if len(self.recent) > self.CAP:
            self.unseen.discard(self.recent.pop(0))

    def receive(self, request_id):
        assert request_id not in self.recent and request_id not in self.pending, "DuplicateRequest"
        assert len(self.pending) < self.CAP, "PendingLimit"
        self.record(request_id)
        self.pending[request_id] = "held"

    def sign(self, request_id):
        """Signing begins: from here a withdrawal changes nothing."""
        assert request_id in self.pending, "UnknownRequest"
        assert self.pending[request_id] != "withdrawn", "SignedAfterWithdraw"
        assert not self.revoked, "SignedAfterRevoke"
        self.pending[request_id] = "signing"

    def withdraw(self, request_id):
        """What the request was: "withdrawn" (held, now off the approval
        screen and owed a status 2, or 1 when the person had declined it
        already), "signing", "answered" or "unseen"."""
        if request_id in self.pending:
            if self.pending[request_id] == "held":
                self.pending[request_id] = "withdrawn"
            return self.pending[request_id]
        if request_id in self.recent:
            return "unseen" if request_id in self.unseen else "answered"
        self.see(request_id)
        return "unseen"

    def see(self, request_id):
        """Records an id never received: withdrawn, or answered 6 (§6.4)."""
        if request_id not in self.recent:
            self.record(request_id)
            self.unseen.add(request_id)

    def answer(self, request_id, status):
        assert request_id in self.pending, "UnknownRequest"
        assert self.pending[request_id] != "withdrawn" or status in (1, 2), "WithdrawnStatus %d" % status
        del self.pending[request_id]

    def revoke(self, sent):
        """§5.4: W answers every request before it sends a Revoke; once one is
        sent or received it begins to sign nothing."""
        assert not sent or not self.pending, "RevokeWithPending"
        self.revoked = True

    def state_rules(self, request_id, state):
        """§6.4, §6.7: 6 is answered for a request never received, and only 6
        for one withdrawn before it was received; 7 only for one still
        waiting; only 2, or 1 when declined already, for one withdrawn before
        signing began, also before its result."""
        held = self.pending.get(request_id)
        assert held != "withdrawn" or state in (1, 2), "StateForWithdrawn"
        assert state != 7 or held == "held", "WaitingNotPending"
        assert state != 6 or request_id not in self.recent or request_id in self.unseen, "UnknownForReceived"
        assert state == 6 or request_id not in self.unseen, "StateForUnseen"


REQUEST_STATES = range(8)  # broadcast, declined, not built, built not sent, mined, expired, unknown, waiting
TX_STATES = range(5)       # mined, waiting, expired, absent, unread

def request_state_rules(state, txid, height):
    assert state in REQUEST_STATES, "UnknownRequestState %d" % state
    zero = txid == bytes(32)
    if state in (0, 4, 5):
        assert not zero, "StateNeedsTxid"
    elif state in (1, 2, 6, 7):
        assert zero, "TxidWithoutTransaction"
    assert (height > 0) == (state == 4), "HeightRule"

DETAILS = ("provider", "deposit_address", "deposit_memo", "reference", "quoted")
NO_DETAILS = (None,) * 5

def same_details(a, b):
    """Two readings of one swap's details: the texts equal, `quoted` as a
    number (SWAP §2)."""
    def number(t):
        whole, dot, part = (t or "").partition(".")
        return whole, part.rstrip("0")
    return a[:4] == b[:4] and number(a[4]) == number(b[4])

def answer_detail_rules(is_swap, state, details, caps):
    """§6.7, SWAP §2: state 7 and the five added fields come only from a W
    that set `lifecycle`. The fields are a SwapPaymentResult's for a swap in
    state 0, 3, 4 or 5, or all empty; empty in every other case."""
    assert state != 7 or caps & CAP_LIFECYCLE, "WaitingWithoutLifecycle"
    if not any(details):
        return
    assert is_swap and state in (0, 3, 4, 5), "DetailsWithoutDeposit"
    swap_detail_rules(*details)

def request_status_query(query_id, request_id):
    assert len(query_id) == 16 and len(request_id) == 16
    return query_id + request_id

def request_status_answer(query_id, request_id, state, txid, height, is_swap, caps, details=NO_DETAILS):
    request_state_rules(state, txid, height)
    answer_detail_rules(is_swap, state, details, caps)
    return query_id + request_id + bytes([state]) + txid + u32(height) + lifecycle_texts(caps, *details)

def parse_request_status_answer(body, is_swap, caps):
    assert len(body) >= 16 + 16 + 1 + 32 + 4, "answer length"
    q, r, state, txid = body[:16], body[16:32], body[32], body[33:65]
    height = struct.unpack(">I", body[65:69])[0]
    details, at = read_lifecycle_texts(body, 69, caps, 5)
    assert at == len(body), "answer length"
    request_state_rules(state, txid, height)
    answer_detail_rules(is_swap, state, details, caps)
    return q, r, state, txid, height, tuple(details)

def txid_list_rules(txids):
    assert 1 <= len(txids) <= MAX_TXIDS, "TooManyTxids %d" % len(txids)
    assert all(t != bytes(32) for t in txids), "ZeroTxid"
    assert len(set(txids)) == len(txids), "DuplicateTxid"

def tx_status_query(query_id, txids):
    txid_list_rules(txids)
    return query_id + u16(len(txids)) + b"".join(txids)

def tx_entry_rules(state, height, received):
    assert state in TX_STATES, "UnknownTxState %d" % state
    assert (height > 0) == (state == 0), "HeightRule"
    assert 0 <= received <= MAX_MONEY, "ReceivedAboveMax"
    assert received == 0 or state in (0, 1, 2), "ReceivedWithoutTx"

def tx_status_answer(query_id, entries):
    txid_list_rules([e[0] for e in entries])
    out = query_id + u16(len(entries))
    for txid, state, height, received in entries:
        tx_entry_rules(state, height, received)
        out += txid + bytes([state]) + u32(height) + u64(received)
    return out

def parse_tx_status_answer(body):
    n = struct.unpack(">H", body[16:18])[0]
    assert len(body) == 18 + n * TX_ENTRY, "answer length"
    entries = []
    for i in range(n):
        e = body[18 + i * TX_ENTRY:18 + (i + 1) * TX_ENTRY]
        entries.append((e[:32], e[32], struct.unpack(">I", e[33:37])[0], struct.unpack(">Q", e[37:45])[0]))
    txid_list_rules([e[0] for e in entries])
    for _, state, height, received in entries:
        tx_entry_rules(state, height, received)
    return body[:16], entries

def check_txid_order(path):
    """§6.3: a txid field holds the explorer byte order, the reverse of the
    double-SHA-256 digest of a v4 transaction."""
    v = json.load(open(path))
    digest = hashlib.sha256(hashlib.sha256(bytes.fromhex(v["tx"])).digest()).digest()
    assert digest.hex() == v["digest_order_hex"], "TxidDigest"
    assert digest[::-1].hex() == v["explorer_hex"], "TxidOrder"
    explorer = bytes.fromhex(v["explorer_hex"])
    assert explorer != digest
    body = payment_result(bytes(16), 0, explorer, "")
    assert body[17:49].hex() == v["explorer_hex"], "TxidOrder"

# ---------------------------------------------------------------- handshake (§3, §4)

def id_hs(psk, i):
    return hkdf_expand(hkdf_extract(b"zeconnect/v1/mailbox", psk), b"hs" + bytes([i]), 16)

class State:
    def __init__(self, offer, pk_a, psk):
        self.h = H(b"zeconnect/v1/handshake")
        self.ck = self.h
        self.k, self.n = None, 0
        self.mix_hash(offer)
        self.mix_hash(pk_a)
        self.mix_key(psk)

    def mix_hash(self, x):
        self.h = H(self.h, x)

    def mix_key(self, ikm):
        out = HKDF(self.ck, ikm, b"", 64)
        self.ck, self.k, self.n = out[:32], out[32:], 0

    def seal(self, pt):
        c = aead(self.k, self.n, self.h, pt)
        self.n += 1
        self.mix_hash(c)
        return c

    def open(self, c):
        pt = aead_open(self.k, self.n, self.h, c)
        self.n += 1
        self.mix_hash(c)
        return pt

    def split(self):
        """(root, code key), §4.4."""
        out = HKDF(self.ck, b"", b"zeconnect/v1/split", 64)
        return out[0:32], out[32:64]

# ---------------------------------------------------------------- request code (§6.2.1)

CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # Crockford base32: no I, L, O, U

def request_code(code_key, request_id):
    v = int.from_bytes(HKDF(code_key, request_id, b"zeconnect/v1/request-code", 3), "big") >> 4
    return "".join(CODE_ALPHABET[(v >> shift) & 31] for shift in (15, 10, 5, 0))

# ---------------------------------------------------------------- session (§5)

class Direction:
    def __init__(self, ck, mb):
        self.ck, self.mb, self.n = ck, mb, 0

    def next(self, e):
        mid = hkdf_expand(self.mb, b"id" + u32(e) + u64(self.n), 16)
        out = HKDF(self.ck, b"", b"zeconnect/v1/msg", 64)
        self.ck = out[:32]
        self.n += 1
        return mid, out[32:]

def epoch(root):
    out = HKDF(root, b"", b"zeconnect/v1/epoch", 128)
    return {"aw": Direction(out[0:32], out[64:96]), "wa": Direction(out[32:64], out[96:128])}

def session_frame(mk, mid, ty, body):
    return aead(mk, 0, b"\x01" + mid, block(FRAME - 16, bytes([ty]) + body))

# ---------------------------------------------------------------- checks

def check_xwing(path):
    tests = json.load(open(path))["tests"]
    assert len(tests) == 3, "xwing vector count"
    for v in tests:
        seed, pk = bytes.fromhex(v["seed"]), bytes.fromhex(v["pk"])
        assert xwing_public(seed) == pk, "xwing pk"
        ss, ct = xwing_encaps(pk, bytes.fromhex(v["eseed"]))
        assert ct.hex() == v["ct"] and ss.hex() == v["ss"], "xwing encaps"
        assert xwing_decaps(ct, seed).hex() == v["ss"], "xwing decaps"

# The namespaces of the vectors' accepted swaps that have a form in SWAP §2
# rule 3: a CAIP-19 profile in the Chain Agnostic namespaces registry, or §2.1.
SWAP_NAMESPACES = {"eip155", "solana", "near", "sui", "aptos"}

def check_requests(steps):
    """Across one case, what the wallet says of a request holds together: it
    names one txid for a request, and once a result or an answer named one,
    none says the request was declined, not built or unknown (1, 2, 6), which
    carry no txid themselves (parse_request_status, parse_payment_result). An
    accepted swap (0, 3) names an asset this version has a form for."""
    named, assets = {}, {}
    for s in steps:
        if s["type"] == 0x16:
            assets[s["request_id"]] = s["asset"]
        # a swap result for another kind of request is check_case's ResultKind
        if s["type"] not in (0x11, 0x13, 0x17) or (s["type"] == 0x17 and s["request_id"] not in assets):
            continue
        rid, state = s["request_id"], s["state"] if s["type"] == 0x13 else s["status"]
        # an asset that is no CAIP-19 type is swap_request_rules' refusal
        if s["type"] == 0x17 and state in (0, 3) and _CAIP19_ASSET_TYPE.fullmatch(assets[rid]):
            assert assets[rid].split(":")[0] in SWAP_NAMESPACES, "AcceptedNamespace %s" % assets[rid]
        assert state not in (1, 2, 6) or rid not in named, "ContradictsTxid"
        if state in (0, 3, 4, 5) and s["txid"] != "00" * 32:
            assert named.setdefault(rid, s["txid"]) == s["txid"], "SecondTxid"

FROM_APP = {0x10, 0x12, 0x14, 0x16, 0x18}                          # §7
FROM_WALLET = {0x11, 0x13, 0x15, 0x17, 0x19}

def direction_rules(ty, sender):
    assert ty not in (FROM_WALLET if sender == "app" else FROM_APP), "WrongDirection %#x" % ty

# What the wallet's session does with a RequestWithdraw: hands it to the host,
# which knows whether signing began, or nothing more than recording the id.
WITHDRAW_OUTCOME = {"withdrawn": "withdraw", "signing": "withdraw", "answered": "ignored", "unseen": "ignored"}

def check_step_rules(i, steps):
    """Each step on its own: its direction, the capability it needs, and the
    rules of a payment request."""
    for s in steps:
        direction_rules(s["type"], s["from"])
        if s["type"] in (0x10, 0x16):
            expires_field(i["caps"], s.get("expires"))
        if s["type"] in (0x18, 0x19):
            assert i["caps"] & CAP_LIFECYCLE, "LifecycleUnsupported"
        if s["type"] == 0x10:
            for p in request_rules(s["uri"], i["network"], i["caps"], i["max_payments"], i["max_zat"]):
                assert orchard_receiver_valid(p.address), "OrchardReceiver"
            assert uri_labels(s["uri"]) == s["labels"], "labels"
        if s["type"] in (0x12, 0x14):
            assert i["caps"] & CAP_QUERIES, "QueriesUnsupported"
        if s["type"] == 0x16:
            assert i["caps"] & CAP_SWAPS, "SwapsUnsupported"

def check_case(c):
    i, o = c["inputs"], c["outputs"]
    b = bytes.fromhex
    wh = wallet_hello(i["wallet_name"], i["network"], i["caps"], i["max_payments"])
    check_requests(c["session"])
    check_step_rules(i, c["session"])
    psk, ska = b(i["psk"]), b(i["ska_seed"])
    pk_a = xwing_public(ska)
    commit = H(b"zeconnect/v1/commit", pk_a)
    expiry = i["now"] + i["ttl"]
    offer = offer_bytes(psk, commit, expiry, i["relay"], i["ohttp_relay"], b(i["keys_hash"]), i["app_name"])
    text = "zeconnect1:" + base64.urlsafe_b64encode(offer).decode().rstrip("=")
    assert text == o["offer_text"], "offer text"

    # message 0
    id0 = id_hs(psk, 0)
    k0 = HKDF(b"zeconnect/v1/msg0", psk, b"", 32)
    n_a, n_w = b(i["n_a"]), b(i["n_w"])
    c_a = H(b"zeconnect/v1/sas-commit", n_a)
    # §4.1: message 0 names A's return link of a pairing of §2.2 (empty block otherwise)
    if i["return_link"] is not None:
        link_prefix_rules(i["return_link"])            # A refuses to make the offer otherwise
    link0 = (i["return_link"] or "").encode()
    frame0 = aead(k0, 0, id0, pk_a + c_a + block(4080 - 1216 - 32, link0))
    assert (id0.hex(), frame0.hex()) == (o["id0"], o["frame0"]), "message 0"

    # message 1 (wallet)
    w = State(offer, pk_a, psk)
    ss1, ct1 = xwing_encaps(pk_a, b(i["eseed1"]))
    w.mix_hash(ct1)
    w.mix_key(ss1)
    ske = b(i["ske_seed"])
    pk_e = xwing_public(ske)
    frame1 = ct1 + w.seal(pk_e + n_w + block(1712, wh))
    assert len(frame1) == FRAME
    assert (id_hs(psk, 1).hex(), frame1.hex()) == (o["id1"], o["frame1"]), "message 1"

    # message 2 (app), built from the app's own transcript after opening message 1
    a = State(offer, pk_a, psk)
    a.mix_hash(frame1[:1120])
    a.mix_key(xwing_decaps(frame1[:1120], ska))
    pt = a.open(frame1[1120:])
    assert pt[:1216] == pk_e and pt[1216:1248] == n_w and unblock(pt[1248:]) == wh
    ss2, ct2 = xwing_encaps(pk_e, b(i["eseed2"]))
    frame2 = a.seal(ct2)
    a.mix_key(ss2)
    # §6.1: A sends return_link only to a wallet that set bit 5
    sent_link = i["return_link"] if i["caps"] & CAP_HANDOFF_RETURN else None
    ah = app_hello(i["app_name"], i["max_zat"], sent_link)
    frame2 += a.seal(n_a + block(2912, ah))
    assert len(frame2) == FRAME
    assert (id_hs(psk, 2).hex(), frame2.hex()) == (o["id2"], o["frame2"]), "message 2"

    # wallet completes from its side and must agree
    assert w.open(frame2[:1136]) == ct2
    w.mix_key(xwing_decaps(ct2, ske))
    pt2 = w.open(frame2[1136:])
    assert H(b"zeconnect/v1/sas-commit", pt2[:32]) == c_a, "CommitMismatch"
    assert unblock(pt2[32:]) == ah
    root, code_key = a.split()
    assert w.split() == (root, code_key)
    sas = H(b"zeconnect/v1/sas", pk_a, pk_e, n_a, n_w)
    assert "%06d" % (struct.unpack(">I", sas[:4])[0] % 1000000) == o["code"], "code"
    assert o["handoff_return"] == (handoff_return(sas) if sent_link else None), "handoff_return"
    check_session(i, root, code_key, c["session"], o["handoff_return"] is not None)

def check_session(i, root, code_key, steps, returned=False):
    """Every frame of the session (§5) and what each side may say in it, from
    the root and the request code key of §4.4. `returned`: A took W's return
    (§2.2), which confirms the pairing as a frame from W does (§6.7)."""
    b = bytes.fromhex
    lifecycle = bool(i["caps"] & CAP_LIFECYCLE)
    confirmed = returned or not lifecycle   # A may ask for a payment
    first = lifecycle               # W has sent no frame yet
    details_of = {}                 # swap request id -> the details its result gave
    e, ep, rekey_sk = 0, epoch(root), None
    lost_accept = None              # (eseed, ss, ct) of an accept that did not arrive
    prev_step = None
    prev = None                     # (e, chains) of the epoch before the last switch
    holder = None                   # the accepter, until the offerer's first frame of e+1
    open_queries = {}
    sent = set()                    # request ids sealed by A
    record = SentRecord()           # what A may still ask about (§6.4)
    wallet = WalletRequests()       # what W received and answered
    swap_sent = set()               # the ids in `sent` that are swap requests (SWAP §2)
    for s in steps:
        ty = s["type"]
        if holder is not None and s["from"] != holder:
            holder = None           # the offerer has switched and sent in e+1
        # §5.4: an accepter still holding its accept revokes on the previous
        # epoch's send chain, which the offerer opens whether or not it switched
        se, sep = prev if ty == 0x20 and holder == s["from"] else (e, ep)
        d = sep["aw"] if s["from"] == "app" else sep["wa"]
        mid, mk = d.next(se)
        if s["from"] == "wallet":
            assert not first or ty in (0x19, 0x20), "ConfirmFirst"
            first = False
            confirmed = confirmed or s.get("delivered", True)
        assert ty not in (0x10, 0x16) or confirmed, "NotConfirmed"
        if ty == 0x10:
            body = payment_request(b(s["request_id"]), s["uri"], i["caps"], s.get("expires"))
            assert parse_payment_request(body, i["caps"]) == (b(s["request_id"]), s["uri"], s.get("expires")), "request fields"
            assert request_code(code_key, b(s["request_id"])) == s["code"], "RequestCode"
            record.send(s["request_id"])
            sent.add(s["request_id"])
            if s.get("delivered", True):
                wallet.receive(s["request_id"])
        elif ty == 0x16:
            assert s["request_id"] not in sent, "DuplicateRequest"
            fields = (b(s["request_id"]), s["zat"], s["asset"], s["recipient"], s["label"])
            end = (s.get("expires"), s.get("owed"))
            body = swap_request(*fields, i["max_zat"], i["caps"], *end)
            assert parse_swap_request(body, i["max_zat"], i["caps"]) == (*fields, *end), "swap request fields"
            assert body.hex() == s["body"], "swap request body"
            record.send(s["request_id"])
            sent.add(s["request_id"])
            swap_sent.add(s["request_id"])
            if s.get("delivered", True):
                wallet.receive(s["request_id"])
        elif ty == 0x18:
            body = request_withdraw(b(s["request_id"]))
            assert parse_request_withdraw(b(s["body"]), i["caps"]) == body, "withdraw body"
            record.withdraw(s["request_id"])
            if s.get("signing"):
                wallet.sign(s["request_id"])
            if s.get("delivered", True):
                got = WITHDRAW_OUTCOME[wallet.withdraw(s["request_id"])]
                assert got == s["outcome"], "WithdrawOutcome %s here, %s in the core" % (got, s["outcome"])
        elif ty == 0x17:
            assert s["request_id"] in swap_sent, "ResultKind"
            fields = (b(s["request_id"]), s["status"], b(s["txid"]), s["provider"], s["deposit_address"],
                      s["deposit_memo"], s["reference"], s["reason"])
            body = swap_result(*fields, i["caps"], s.get("quoted"))
            assert parse_swap_result(b(s["body"]), i["caps"]) == (*fields, s.get("quoted")), "swap result fields"
            details_of[s["request_id"]] = tuple(s.get(k) for k in DETAILS)
            assert body.hex() == s["body"], "swap result body"
            wallet.answer(s["request_id"], s["status"])
            if s.get("delivered", True):
                record.answered(s["request_id"])
        elif ty == 0x11:
            assert s["request_id"] not in swap_sent, "ResultKind"
            fields = (b(s["request_id"]), s["status"], b(s["txid"]), s["reason"])
            parsed = parse_payment_result(b(s["body"]))
            body = payment_result(*fields)
            assert parsed == fields, "result fields"
            assert body.hex() == s["body"], "result body"
            wallet.answer(s["request_id"], s["status"])
            if s.get("delivered", True):
                record.answered(s["request_id"])
        elif ty == 0x12:
            assert record.may_query(s["request_id"]), "UnknownRequest"
            body = request_status_query(b(s["query_id"]), b(s["request_id"]))
            assert body.hex() == s["body"], "query body"
            assert s["query_id"] not in open_queries, "DuplicateQuery"
            open_queries[s["query_id"]] = ("request", s["request_id"])
        elif ty == 0x13:
            fields = (b(s["query_id"]), b(s["request_id"]), s["state"], b(s["txid"]), s["height"])
            is_swap, details = s["request_id"] in swap_sent, tuple(s.get(k) for k in DETAILS)
            parsed = parse_request_status_answer(b(s["body"]), is_swap, i["caps"])
            body = request_status_answer(*fields, is_swap, i["caps"], details)
            assert parsed == (*fields, details), "answer fields"
            assert not any(details) or same_details(details_of.get(s["request_id"], details), details), "SecondDetails"
            wallet.state_rules(s["request_id"], s["state"])
            if s["state"] == 6:
                wallet.see(s["request_id"])
            assert body.hex() == s["body"], "answer body"
            assert open_queries.pop(s["query_id"], None) == ("request", s["request_id"]), "AnswerMismatch"
        elif ty == 0x14:
            txids = [b(t) for t in s["txids"]]
            body = tx_status_query(b(s["query_id"]), txids)
            assert body.hex() == s["body"], "query body"
            assert s["query_id"] not in open_queries, "DuplicateQuery"
            open_queries[s["query_id"]] = ("tx", s["txids"])
        elif ty == 0x15:
            entries = [(b(x["txid"]), x["state"], x["height"], x["received_zat"]) for x in s["entries"]]
            parsed = parse_tx_status_answer(b(s["body"]))
            body = tx_status_answer(b(s["query_id"]), entries)
            assert parsed == (b(s["query_id"]), entries), "answer fields"
            assert body.hex() == s["body"], "answer body"
            want = ("tx", [x["txid"] for x in s["entries"]])
            assert open_queries.pop(s["query_id"], None) == want, "AnswerMismatch"
        elif ty == 0x30:
            # §5.3: an offer sent while one is outstanding is the same key again
            assert rekey_sk is None or rekey_sk == b(s["seed"]), "ResendNewKey"
            rekey_sk = b(s["seed"])
            body = xwing_public(rekey_sk)
        elif ty == 0x31 and s.get("copy"):
            # §5.3: the accepter answers a re-sent offer of the key it
            # accepted with the same ctR, sealed under the epoch the offer
            # opened in (the offerer's current one)
            assert lost_accept is not None, "CopyWithoutLostAccept"
            assert prev_step is not None and prev_step["type"] == 0x30 and b(prev_step["seed"]) == rekey_sk, \
                "CopyWithoutReSentOffer"
            assert b(s["eseed"]) == lost_accept[0], "AcceptCopyChanged"
            _, ss, body = lost_accept
            lost_accept = None
        elif ty == 0x31:
            ss, body = xwing_encaps(xwing_public(rekey_sk), b(s["eseed"]))
            assert xwing_decaps(body, rekey_sk) == ss
            if not s.get("delivered", True):
                lost_accept = (b(s["eseed"]), ss, body)
        elif ty == 0x19:
            parse_pairing_confirmed(b(s["body"]), i["caps"])
            body = b""
        else:
            if s["from"] == "wallet":
                wallet.revoke(sent=True)
            body = b""
        f = session_frame(mk, mid, ty, body)
        assert (mid.hex(), f.hex()) == (s["id"], s["frame"]), "session step type %#x" % ty
        if ty == 0x31 and lost_accept is None:
            root = HKDF(root, ss, b"zeconnect/v1/rekey", 32)
            prev, holder = (e, ep), s["from"]
            e, ep, rekey_sk = e + 1, epoch(root), None
        prev_step = s

def check_url_vectors(path):
    """tests/vectors/offer-urls.json: each URL gets its verdict as the
    offer's relay and as its ohttp_relay."""
    cases = json.load(open(path))["cases"]
    for c in cases:
        for rule, key in ((origin_rules, "relay"), (url_rules, "ohttp_relay")):
            try:
                rule(c["url"])
                ok = True
            except AssertionError:
                ok = False
            assert ok == c[key], "offer URL %r as %s (%s)" % (c["url"], key, c["why"])
    return len(cases)

def check_link_vectors(path):
    """tests/vectors/link-prefix.json: each link gets its verdict."""
    cases = json.load(open(path))["cases"]
    for c in cases:
        try:
            link_prefix_rules(c["link"])
            ok = True
        except AssertionError:
            ok = False
        assert ok == c["valid"], "link_prefix %r (%s)" % (c["link"], c["why"])
    return len(cases)

def main():
    data = json.load(open(sys.argv[1]))
    if len(sys.argv) > 2:
        check_xwing(sys.argv[2])
        print("xwing draft-06 vectors: ok")
    if len(sys.argv) > 3:
        check_txid_order(sys.argv[3])
        print("txid order vector: ok")
    if len(sys.argv) > 4:
        print("unified address vectors: %d ok" % check_ua_vectors(sys.argv[4]))
    if len(sys.argv) > 5:
        print("link_prefix vectors: %d ok" % check_link_vectors(sys.argv[5]))
    if len(sys.argv) > 6:
        print("offer URL vectors: %d ok" % check_url_vectors(sys.argv[6]))
    assert MAX_TXIDS == 90 and 16 + 2 + 90 * TX_ENTRY <= MAX_BODY < 16 + 2 + 91 * TX_ENTRY
    for n, c in enumerate(data["cases"]):
        check_case(c)
    print("cases: %d ok" % len(data["cases"]))

if __name__ == "__main__":
    main()
