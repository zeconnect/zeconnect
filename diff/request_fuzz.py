"""Request body differential lane: generated bodies, honest and broken, of
every type the request lifecycle (CONNECT §6.7) touches, decided by
diff/connect_ref.py and by the Rust core (core/examples/check_requests.rs).
A PaymentRequest (0x10), a SwapPaymentRequest (0x16) and a RequestWithdraw
(0x18) are decided as a wallet that never saw the request would; a
SwapPaymentResult (0x17), a RequestStatusAnswer (0x13) and a PairingConfirmed
(0x19) as an app waiting for exactly that body would. Both must refuse a body
or read the same fields from it, each payment's label, message and memo text
(§6.2 rules 6 and 8) among them.

python -I request_fuzz.py make cases.jsonl <count>
python -I request_fuzz.py check cases.jsonl verdicts.txt
"""
import base64
import importlib.util
import json
import os
import random
import struct
import sys
import urllib.parse

_spec = importlib.util.spec_from_file_location(
    "connect_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "connect_ref.py"))
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

UA_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core", "tests", "vectors", "ua-revisions.json")
CAPS = ref.CAP_MULTI_RECIPIENT | ref.CAP_NU63 | ref.CAP_SWAPS | ref.CAP_QUERIES
EXPIRES = [0, 1, 2, 2**31, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1]
# every character rule 8 bars between two letters, and the ones on each side
# of a barred range
BARRED = [c for c in range(0x110000) if not 0xD800 <= c < 0xE000 and ref.BARRED.search("a%sb" % chr(c))]
BESIDE = [c for c in sorted({d + k for d in BARRED for k in (-1, 1)} - set(BARRED)) if c > 0] + [
    0x061C, 0x200C, 0x200D, 0x200E, 0x200F]
EDGES = [c for c in BARRED if c < 0x100 or not {c - 1, c + 1} <= set(BARRED)]
TEXTS = ["hi", "Rent for May\nand June", "Zo\u00eb \u2713 \u6771\u4eac", "\U0001f469\u200d\U0001f4bb", "\u0645\u200f 5", " ", "\n", "a+b&c=%41"]
# what rule 8 decides by the character before: each base with each selector,
# and the characters that are blank
PLACED = ["#", "7", "\u00a9", "\u2764", "\u845b", "\U00020bb7", "\u1820", "\u1810", "a", "\u00e9", "\u3000", "\u2800", "\u200d", "\u061c",
          "\u00a0", "\u180b", "\u180f", "\ufe00", "\ufe0f", "\U000e0100", "\U000e01ef"]
ONE_LINE = [t for t in TEXTS if "\n" not in t]     # a label or a message
# memo bytes of each ZIP 302 form: text, "no memo", reserved, arbitrary data
FORMS = [b"", b"\x00", bytes(512), b"\xf6", b"\xf6" + bytes(511), b"\xf6\x00", b"\xf6\x01", b"\xf6" + bytes(510) + b"\x01",
         b"\xf5", b"\xf5" + bytes(511), b"\xf7", b"\xfe" + bytes(511), b"\xff", b"\xff" * 512, b"\xfftext",
         b"hi\x00", b"hi" + bytes(510), b"\x00hi", b"h\x00i", b"a" * 512, b"a" * 513, b"a" * 511 + b"\x00", b"a" * 512 + b"\x00",
         "\u00e9".encode() * 256, b"a" + "\u00e9".encode() * 255 + b"\xc3", b"\xc3", b"\xc0\x80", b"\xed\xa0\x80",
         b"\xf4\x8f\xbf\xbf", b"\xf4\x90\x80\x80", b"\xf0\x80\x80\x80", b"\x80", b"\xef\xbb\xbfhi"]

# `owed` and `quoted` (SWAP §2)
DECIMALS = ["", "1", "0.1", "1.0", "10", "12.50", "0.000001", "9" * 40, "0." + "0" * 37 + "1",
            "0", "0.0", "00", "00.1", "01", "1.", ".1", ".", "1.0.0", "1,5", "+1", "-1", "1e3", " 1", "1 ", "1\n", "\u0661",
            "0x1", "NaN", "0." + "0" * 38, "1" * 41, "0." + "0" * 38 + "1"]


def b64(m):
    return base64.urlsafe_b64encode(m).decode().rstrip("=")


def uri_of(address, memo=None, message=None, label=None):
    out = "zcash:%s?amount=0.00000001" % address
    if memo is not None:
        out += "&memo=" + b64(memo)
    if message is not None:
        out += "&message=" + urllib.parse.quote(message, safe="")
    if label is not None:
        out += "&label=" + urllib.parse.quote(label, safe="")
    return out


def request_body(rng, uri, tail):
    u = uri.encode()
    return rng.randbytes(16) + struct.pack(">H", len(u)) + u + tail


def s(t):
    return struct.pack(">H", len(t.encode())) + t.encode()


def swap_body(rng, label, tail):
    return (rng.randbytes(16) + struct.pack(">Q", 1 + rng.randrange(10**8))
            + s("eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")
            + s("0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2") + s(label) + tail)


def swap_result_body(rng, status, details, reason, tail):
    txid = rng.randbytes(32) if status in (0, 3) else bytes(32)
    return rng.randbytes(16) + bytes([status]) + txid + b"".join(map(s, details)) + s(reason) + tail


def answer_body(rng, state, tail):
    txid = rng.randbytes(32) if state in (0, 3, 4, 5) else bytes(32)
    return rng.randbytes(32) + bytes([state]) + txid + struct.pack(">I", 9 if state == 4 else 0) + tail


def random_decimal(rng):
    if rng.randrange(3) == 0:
        return rng.choice(DECIMALS)
    return "".join(rng.choice("0123456789.") for _ in range(1 + rng.randrange(8)))


def random_expires(rng):
    return rng.choice(EXPIRES) if rng.randrange(3) == 0 else rng.getrandbits(1 + rng.randrange(64))


def random_text(rng, texts=ONE_LINE):
    if rng.randrange(3) == 0:
        return "".join(rng.choice(PLACED) for _ in range(1 + rng.randrange(4)))
    return "".join(rng.choice(texts) if rng.randrange(8) else chr(rng.choice(BARRED + BESIDE))
                   for _ in range(1 + rng.randrange(3)))


def random_memo(rng):
    k = rng.randrange(6)
    if k == 0:
        return rng.choice(FORMS)
    if k == 1:                                        # a first byte of any value
        return bytes([rng.randrange(256)]) + rng.randbytes(rng.randrange(4))
    if k == 2:                                        # text up to and past 512 bytes
        t = random_text(rng, TEXTS).encode()
        return (t * 512)[:rng.choice([510, 511, 512, 513])]
    return random_text(rng, TEXTS).encode() + bytes(rng.randrange(3))


def make(out_path, n):
    rng = random.Random(0x18)
    ua = json.load(open(UA_VECTORS))["addresses"]
    payees = {net: [a["sent"] for a in ua if a["network"] == net and a["sent"]] for net in (0, 1, 2)}
    with open(out_path, "w") as f:
        def put(ty, body, caps, net=1, swap=False):
            f.write(json.dumps({"type": ty, "body": body.hex(), "network": net, "caps": caps, "max_payments": 0,
                                "max_zat": 10**9, "swap": swap}) + "\n")

        def each_kind(tail, caps):
            """A payment request and a swap request with the same end, the
            swap request also with an empty `owed` behind it."""
            net = rng.randrange(3)
            put(0x10, request_body(rng, uri_of(rng.choice(payees[net])), tail), caps, net)
            put(0x16, swap_body(rng, "Ana", tail), caps)
            put(0x16, swap_body(rng, "Ana", tail + s("")), caps)

        on, off = CAPS | ref.CAP_LIFECYCLE, CAPS
        for e in EXPIRES:
            each_kind(struct.pack(">Q", e), on)
            each_kind(struct.pack(">Q", e), off)    # a field the wallet did not ask for
        for tail in (b"", bytes(7), b"\x01" * 7, b"\x01" * 9, b"\x01" * 16):
            each_kind(tail, on)
            each_kind(tail, off)
        for size in (0, 1, 15, 16, 17, 24):
            for caps in (on, off, ref.CAP_LIFECYCLE | ref.CAP_QUERIES, 0):
                put(0x18, rng.randbytes(size), caps)
        for body in (b"", b"\x00", b"\x01"):
            for caps in (on, off, ref.CAP_LIFECYCLE | ref.CAP_QUERIES):
                put(0x19, body, caps)
        end = struct.pack(">Q", 1_800_000_000)
        built, none = ("near-intents", "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe", "memo", "ref"), ("",) * 4
        for d in DECIMALS:
            put(0x16, swap_body(rng, "Ana", end + s(d)), on)
            for status in (0, 1, 2, 3):
                put(0x17, swap_result_body(rng, status, built if status in (0, 3) else none, "", s(d)), on)
            for state in range(9):
                for swap in (False, True):
                    put(0x13, answer_body(rng, state, b"".join(map(s, built + (d,)))), on, swap=swap)
        for status in (0, 1, 2, 3):                   # `quoted` missing, and one not asked for
            for tail in (b"", s(""), s("1.5"), s("") + b"\x00"):
                for caps in (on, off):
                    put(0x17, swap_result_body(rng, status, built if status in (0, 3) else none, "", tail), caps)
        for state in range(9):
            for tail in (b"", bytes(10), bytes(8), bytes(12), b"".join(map(s, none + ("1.5",))),
                         b"".join(map(s, ("", built[1], "", "", ""))), b"".join(map(s, (built[0], "", "", "", ""))),
                         b"".join(map(s, built[:2] + ("", "", ""))), b"".join(map(s, built[:2] + ("a b", "", "")))):
                for caps in (on, off):
                    for swap in (False, True):
                        put(0x13, answer_body(rng, state, tail), caps, swap=swap)
        for net in (0, 1, 2):                         # every payee, alone and beside another
            for p in payees[net]:
                put(0x10, request_body(rng, uri_of(p), end), on, net)
                put(0x10, request_body(rng, uri_of(payees[net][0]) + "&address.1=%s&amount.1=0.5" % p, end), on, net)
        a = payees[1][0]
        for extra in ("&message=", "&memo=", "&label=", "&memo=aGk", "&memo=aGl", "&memo=AB"):
            put(0x10, request_body(rng, uri_of(a) + extra, end), on)    # empty, and unused memo bits set
        for m in FORMS + [bytes([c]) for c in range(256)]:
            put(0x10, request_body(rng, uri_of(a, memo=m), end), on)
        for c in EDGES + BESIDE:                      # each text field, each edge of rule 8
            t = "a%sb" % chr(c)
            put(0x10, request_body(rng, uri_of(a, memo=t.encode()), end), on)
            put(0x10, request_body(rng, uri_of(a, message=t), end), on)
            put(0x10, request_body(rng, uri_of(a, label=t), end), on)
            put(0x16, swap_body(rng, t, end + s("1.5")), on)
        for _ in range(n):
            caps = on if rng.randrange(4) else off
            tail = struct.pack(">Q", random_expires(rng)) if caps & ref.CAP_LIFECYCLE else b""
            decimal = s(random_decimal(rng)) if tail else b""
            swap, k = bool(rng.randrange(4)), rng.randrange(6)
            details = [rng.choice(["", "x", "x" * 64, "x" * 65, "a b", "\u00e9"]) if rng.randrange(6) == 0 else x for x in built]
            if k == 0:
                ty, net, status = 0x17, 1, rng.randrange(4)
                body = swap_result_body(rng, status, details if status in (0, 3) else none, rng.choice(["", "no"]), decimal)
            elif k == 1:
                ty, net = 0x13, 1
                body = answer_body(rng, rng.randrange(9), b"".join(map(s, details)) + decimal if tail else b"")
            elif k < 4:
                net = rng.randrange(3)
                uri = uri_of(rng.choice(payees[net]), random_memo(rng), random_text(rng) if rng.randrange(2) else None)
                if rng.randrange(2):                  # a second payment, with a memo of its own
                    uri += "&address.1=%s&amount.1=0.5&memo.1=%s" % (rng.choice(payees[net]), b64(random_memo(rng)))
                ty, body = 0x10, request_body(rng, uri, tail)
            else:
                ty, net, body = 0x16, 1, swap_body(rng, rng.choice(["", "Ana", random_text(rng)]), tail + decimal)
            k = rng.randrange(8)
            if k == 0:                                # cut short
                body = body[:-1 - rng.randrange(9)]
            elif k == 1:                              # bytes after the end
                body += rng.randbytes(1 + rng.randrange(9))
            elif k == 2:
                at = rng.randrange(len(body))
                body = body[:at] + bytes([body[at] ^ 1 << rng.randrange(8)]) + body[at + 1:]
            put(ty, body, caps, net, swap)


def as_json(fields):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in fields}


def read(c):
    """The fields of an accepted body, as the core's driver prints them."""
    body, caps = bytes.fromhex(c["body"]), c["caps"]
    if c["type"] == 0x18:
        return {"request_id": ref.parse_request_withdraw(body, caps).hex()}
    if c["type"] == 0x19:
        return ref.parse_pairing_confirmed(body, caps) or {}
    if c["type"] == 0x17:
        names = ("request_id", "status", "txid", *ref.DETAILS[:4], "reason", "quoted")
        return as_json(zip(names, ref.parse_swap_result(body, caps)))
    if c["type"] == 0x13:
        *fields, details = ref.parse_request_status_answer(body, c["swap"], caps)
        return as_json(zip(("query_id", "request_id", "state", "txid", "height", *ref.DETAILS), (*fields, *details)))
    if c["type"] == 0x16:
        assert caps & ref.CAP_SWAPS, "SwapsUnsupported"
        request_id, zat, asset, recipient, label, expires, owed = ref.parse_swap_request(body, c["max_zat"], caps)
        return {"request_id": request_id.hex(), "zat": zat, "asset": asset, "recipient": recipient, "label": label,
                "expires": expires, "owed": owed}
    request_id, uri, expires = ref.parse_payment_request(body, caps)
    pays = ref.request_rules(uri, c["network"], caps, c["max_payments"], c["max_zat"])
    return {"request_id": request_id.hex(), "payments": [p._asdict() for p in pays], "expires": expires}


# The refusals the cases reach, by connect_ref's first word.
REACHED = ("Swap(owed)", "Swap(quoted)", "Swap(owed", "Swap(quoted", "WaitingWithoutLifecycle",
           "DetailsWithoutDeposit", "SwapDetailsWithoutDeposit", "UnknownRequestState", "confirmed", "answer", "short",
           "ExpiresField", "ExpiresZero", "LifecycleUnsupported", "withdraw", "MemoForm", "MemoUtf8", "MemoControl",
           "MemoBlank", "LabelControl", "LabelBlank", "ZIP321", "request", "swap")


def verdict(c):
    """(fields or None, connect_ref's reason for refusing)."""
    try:
        return read(c), ""
    except UnicodeDecodeError:
        return None, "Utf8"
    except AssertionError as e:
        return None, str(e)


def check(cases_path, rust_path):
    cases = [json.loads(l) for l in open(cases_path)]
    rust = open(rust_path).read().split("\n")[:len(cases)]
    assert len(rust) == len(cases) and all(rust), "verdict count"
    bad, reasons, ok, memos, public = [], {}, 0, 0, 0
    for c, r in zip(cases, rust):
        py, why = verdict(c)
        rs = json.loads(r[3:]) if r.startswith("ok ") else None
        ok += py is not None
        memos += py is not None and any(p["memo"] is not None for p in py.get("payments", []))
        public += py is not None and any(p["public"] for p in py.get("payments", []))
        word = why.split(" ")[0]
        reasons[word] = reasons.get(word, 0) + 1
        if py != rs:
            bad.append(("%#x caps %#x ...%s" % (c["type"], c["caps"], c["body"][-120:]),
                        "python %s" % (why or json.dumps(py)[-200:]), "rust %s" % r[-200:]))
    for b in bad[:12]:
        print(*b, sep="\n  ")
    print("request bodies: %d, accepted by python %d (%d with a memo, %d with a transparent payee), disagreements %d"
          % (len(cases), ok, memos, public, len(bad)))
    print("  refused here: " + ", ".join("%s %d" % kv for kv in sorted(reasons.items()) if kv[0]))
    missing = [w for w in REACHED if w not in reasons]
    assert not missing, "no case reaches %s" % missing
    assert ok and memos and public, "no accepted body, memo or transparent payee"
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], int(sys.argv[3]))
    else:
        check(sys.argv[2], sys.argv[3])
