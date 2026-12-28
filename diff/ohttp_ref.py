"""Second implementation of the mailbox's Oblivious HTTP binding
(docs/CONNECT.md §3.1), written from RFC 9458 (Oblivious HTTP), RFC 9292
(binary HTTP), RFC 9180 (HPKE, base mode, two-stage KDF) and
draft-connolly-cfrg-xwing-kem-06. X-Wing comes from connect_ref.py.

  python -I ohttp_ref.py check <rust-cases.json>
      For each case: the key configuration parses, its hash and public key
      match the seed, the gateway opens the Rust client's request into the
      recorded operation, and the answer sealed with the recorded nonce is
      byte-identical to the Rust gateway's.
  python -I ohttp_ref.py make <out.json> [N]
      Requests encapsulated here with recorded X-Wing randomness, for
      core/src/ohttp.rs `python_vectors` to open.
  python -I ohttp_ref.py hpke <hpke-pq-a5.json>
      The suite's published vector: draft-ietf-hpke-pq-05 Appendix A.5.
"""

import hashlib
import hmac
import importlib.util
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

sys.dont_write_bytecode = True

_spec = importlib.util.spec_from_file_location(
    "connect_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "connect_ref.py"))
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

KEM, KDF, AEAD = 0x647A, 0x0001, 0x0003
NPK, NENC, NK, NN, NH = 1216, 1120, 32, 12, 32
FRAME = 4096
PLAIN = 4160
ENC_REQUEST = 7 + NENC + PLAIN + 16
ENC_RESPONSE = 32 + PLAIN + 16
SUITE_ID = b"HPKE" + struct.pack(">HHH", KEM, KDF, AEAD)


def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def labeled_extract(salt, label, ikm):                       # RFC 9180 §4
    return extract(salt, b"HPKE-v1" + SUITE_ID + label + ikm)


def labeled_expand(prk, label, info, n):
    return expand(prk, struct.pack(">H", n) + b"HPKE-v1" + SUITE_ID + label + info, n)


def key_schedule(shared_secret, info):                       # RFC 9180 §5.1, mode_base
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, b"secret", b"")
    return (labeled_expand(secret, b"key", ctx, NK),
            labeled_expand(secret, b"base_nonce", ctx, NN),
            labeled_expand(secret, b"exp", ctx, NH))


def export(exporter_secret, context, n):                     # RFC 9180 §5.3
    return labeled_expand(exporter_secret, b"sec", context, n)


def header(key_id):
    return bytes([key_id]) + struct.pack(">HHH", KEM, KDF, AEAD)


def info(key_id):                                            # RFC 9458 §4.3
    return b"message/bhttp request\x00" + header(key_id)


# ------------------------------------------------------------ RFC 9292

def varint(v):                                               # RFC 9000 §16
    if v < 1 << 6:
        return bytes([v])
    if v < 1 << 14:
        return struct.pack(">H", 0x4000 | v)
    if v < 1 << 30:
        return struct.pack(">I", 0x80000000 | v)
    return struct.pack(">Q", 0xC000000000000000 | v)


def read_varint(b, i):
    first = b[i]
    n = 1 << (first >> 6)
    assert i + n <= len(b), "truncated varint"
    v = first & 0x3F
    for k in range(1, n):
        v = (v << 8) | b[i + k]
    return v, i + n


def read_vec(b, i):
    n, i = read_varint(b, i)
    assert i + n <= len(b), "truncated"
    return b[i:i + n], i + n


def vec(x):
    return varint(len(x)) + x


def padded(m):
    assert len(m) <= PLAIN, len(m)
    return m + b"\x00" * (PLAIN - len(m))


def encode_request(op, ident, frame):                        # §3.1, RFC 9292 §3
    path = b"/m/" + ident.hex().encode()
    return padded(b"\x00" + vec(op.encode()) + vec(b"https") + vec(b"") + vec(path)
                  + vec(b"") + vec(frame) + vec(b""))


def decode_request(b):
    assert len(b) == PLAIN
    assert b[0] == 0, "known-length request"
    i = 1
    method, i = read_vec(b, i)
    scheme, i = read_vec(b, i)
    authority, i = read_vec(b, i)
    path, i = read_vec(b, i)
    fields, i = read_vec(b, i)
    content, i = read_vec(b, i)
    trailers, i = read_vec(b, i)
    assert not any(b[i:]), "padding"
    assert method in (b"PUT", b"GET", b"DELETE") and scheme == b"https" and authority == b""
    assert fields == b"" and trailers == b""
    assert path[:3] == b"/m/" and len(path) == 35
    hexid = path[3:].decode()
    assert all(c in "0123456789abcdef" for c in hexid)
    assert len(content) == (FRAME if method == b"PUT" else 0)
    return method.decode(), bytes.fromhex(hexid), content


def encode_response(status, body):
    assert 200 <= status <= 599 and len(body) <= FRAME
    return padded(b"\x01" + varint(status) + vec(b"") + vec(body) + vec(b""))


def decode_response(b):
    assert len(b) == PLAIN and b[0] == 1
    status, i = read_varint(b, 1)
    assert 200 <= status <= 599, "final status only"
    fields, i = read_vec(b, i)
    body, i = read_vec(b, i)
    trailers, i = read_vec(b, i)
    assert fields == b"" and trailers == b"" and not any(b[i:]) and len(body) <= FRAME
    return status, body


# ------------------------------------------------------------ RFC 9458

def parse_keys(body):                                        # §3.2, first X-Wing entry
    i, found = 0, None
    while i < len(body):
        n = struct.unpack(">H", body[i:i + 2])[0]
        cfg = body[i + 2:i + 2 + n]
        assert len(cfg) == n, "truncated config"
        i += 2 + n
        key_id, kem = cfg[0], struct.unpack(">H", cfg[1:3])[0]
        npk = {KEM: NPK, 0x0020: 32, 0x0010: 65, 0x0011: 97, 0x0012: 133, 0x0021: 56}[kem]
        pk = cfg[3:3 + npk]
        m = struct.unpack(">H", cfg[3 + npk:5 + npk])[0]
        assert m >= 4 and m % 4 == 0 and 5 + npk + m == len(cfg)
        algs = [struct.unpack(">HH", cfg[5 + npk + 4 * k:9 + npk + 4 * k]) for k in range(m // 4)]
        if found is None and kem == KEM and (KDF, AEAD) in algs:
            found = (key_id, pk)
    assert i == len(body) and found is not None
    return found


def keys_hash(body):
    return hashlib.sha256(b"zeconnect/v1/ohttp-keys" + body).digest()


def seal_request(key_id, pk, plain, eseed):
    ss, enc = ref.xwing_encaps(pk, eseed)
    key, base_nonce, exp = key_schedule(ss, info(key_id))
    ct = ChaCha20Poly1305(key).encrypt(base_nonce, plain, b"")
    return header(key_id) + enc + ct, export(exp, b"message/bhttp response", max(NK, NN)), enc


def open_request(key_id, sk, enc_request):
    assert len(enc_request) == ENC_REQUEST
    assert enc_request[:7] == header(key_id), "header"
    enc, ct = enc_request[7:7 + NENC], enc_request[7 + NENC:]
    ss = ref.xwing_decaps(enc, sk)
    key, base_nonce, exp = key_schedule(ss, info(key_id))
    plain = ChaCha20Poly1305(key).decrypt(base_nonce, ct, b"")
    return plain, export(exp, b"message/bhttp response", max(NK, NN)), enc


def response_aead(secret, enc, nonce):                       # §4.4
    prk = extract(enc + nonce, secret)
    return expand(prk, b"key", NK), expand(prk, b"nonce", NN)


def seal_response(secret, enc, nonce, plain):
    k, n = response_aead(secret, enc, nonce)
    return nonce + ChaCha20Poly1305(k).encrypt(n, plain, b"")


def open_response(secret, enc, enc_response):
    assert len(enc_response) == ENC_RESPONSE
    nonce, ct = enc_response[:32], enc_response[32:]
    k, n = response_aead(secret, enc, nonce)
    return ChaCha20Poly1305(k).decrypt(n, ct, b"")


def gateway_keys(key_id, seed):
    pk = ref.xwing_public(seed)
    cfg = bytes([key_id]) + struct.pack(">H", KEM) + pk + struct.pack(">HHH", 4, KDF, AEAD)
    return struct.pack(">H", len(cfg)) + cfg


def check(path):
    cases = json.load(open(path))["cases"]
    for c in cases:
        seed, key_id = bytes.fromhex(c["seed"]), c["key_id"]
        keys = bytes.fromhex(c["keys"])
        assert keys == gateway_keys(key_id, seed), "key configuration"
        assert keys_hash(keys).hex() == c["keys_hash"]
        assert parse_keys(keys) == (key_id, ref.xwing_public(seed))
        plain, secret, enc = open_request(key_id, seed, bytes.fromhex(c["enc_request"]))
        op, ident, frame = decode_request(plain)
        assert (op, ident.hex(), frame.hex()) == (c["op"], c["id"], c["frame"]), "request"
        answer = encode_response(c["status"], bytes.fromhex(c["body"]))
        resp = seal_response(secret, enc, bytes.fromhex(c["response_nonce"]), answer)
        assert resp.hex() == c["enc_response"], "response bytes"
        assert decode_response(open_response(secret, enc, resp)) == (c["status"], bytes.fromhex(c["body"]))
    # controls: each must be refused
    c = cases[0]
    seed, key_id = bytes.fromhex(c["seed"]), c["key_id"]
    req = bytes.fromhex(c["enc_request"])
    flipped = bytearray(req)
    flipped[-1] ^= 1
    other_id = bytearray(req)
    other_id[0] ^= 1
    plain, _, _ = open_request(key_id, seed, req)
    nonzero = bytearray(plain)
    nonzero[-1] = 1
    keys = bytes.fromhex(c["keys"])
    controls = [
        ("flipped ciphertext byte", lambda: open_request(key_id, seed, bytes(flipped))),
        ("other key id", lambda: open_request(key_id, seed, bytes(other_id))),
        ("short request", lambda: open_request(key_id, seed, req[:-1])),
        ("non-zero padding", lambda: decode_request(bytes(nonzero))),
        ("trailing byte after keys", lambda: parse_keys(keys + b"\x00")),
    ]
    for what, f in controls:
        try:
            f()
        except Exception:
            print("control: %s refused" % what)
            continue
        raise SystemExit("control accepted: " + what)
    print("ohttp cases: %d ok" % len(cases))


def hpke_pq(path):                                           # draft-ietf-hpke-pq-05 Appendix A.5
    v = json.load(open(path))
    f = lambda x, k: bytes.fromhex(x[k])
    assert ref.xwing_public(f(v, "skRm")) == f(v, "pkRm"), "public key"
    ss = ref.xwing_decaps(f(v, "enc"), f(v, "skRm"))
    assert ss == f(v, "shared_secret"), "shared secret"
    key, base_nonce, exp = key_schedule(ss, f(v, "info"))
    assert (key, base_nonce, exp) == (f(v, "key"), f(v, "base_nonce"), f(v, "exporter_secret")), "key schedule"
    for i, e in enumerate(v["encryptions"]):
        nonce = (int.from_bytes(base_nonce, "big") ^ i).to_bytes(NN, "big")
        assert nonce == f(e, "nonce"), "nonce"
        assert ChaCha20Poly1305(key).encrypt(nonce, f(e, "pt"), f(e, "aad")) == f(e, "ct"), "ciphertext"
    for e in v["exports"]:
        assert export(exp, f(e, "context"), 32) == f(e, "value"), "export"
    print("hpke-pq Appendix A.5: %d encryptions, %d exports ok" % (len(v["encryptions"]), len(v["exports"])))


def make(path, n):
    out = []
    for i in range(n):
        seed = hashlib.sha256(b"zeconnect ohttp python vectors" + struct.pack(">I", i)).digest()
        key_id = seed[1]
        keys = gateway_keys(key_id, seed)
        op = ["PUT", "GET", "DELETE"][i % 3]
        ident = hashlib.sha256(seed + b"id").digest()[:16]
        frame = b"".join(hashlib.sha256(seed + b"frame" + struct.pack(">I", k)).digest()
                         for k in range(FRAME // 32)) if op == "PUT" else b""
        eseed = hashlib.sha512(seed + b"eseed").digest()
        req, secret, enc = seal_request(key_id, ref.xwing_public(seed), encode_request(op, ident, frame), eseed)
        status, body = [(201, b""), (200, hashlib.sha256(seed).digest() * 128), (204, b"")][i % 3]
        nonce = hashlib.sha256(seed + b"response nonce").digest()
        resp = seal_response(secret, enc, nonce, encode_response(status, body))
        out.append({"seed": seed.hex(), "key_id": key_id, "keys_hash": keys_hash(keys).hex(), "op": op,
                    "id": ident.hex(), "frame": frame.hex(), "enc_request": req.hex(),
                    "status": status, "body": body.hex(), "response_nonce": nonce.hex(),
                    "enc_response": resp.hex()})
    json.dump({"cases": out}, open(path, "w"), indent=1)
    print("wrote %d python cases" % n)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "check":
        check(sys.argv[2])
    elif len(sys.argv) > 2 and sys.argv[1] == "make":
        make(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 6)
    elif len(sys.argv) > 2 and sys.argv[1] == "hpke":
        hpke_pq(sys.argv[2])
    else:
        raise SystemExit(__doc__)
