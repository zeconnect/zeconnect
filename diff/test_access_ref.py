"""The refusals of access_ref.py on hand-made bodies: each refused for its
named rule, and an honest body beside it accepted. Run by diff/run.sh:
python -I test_access_ref.py."""

import importlib.util
import os
import struct

_spec = importlib.util.spec_from_file_location(
    "access_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_ref.py"))
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)

QID = bytes(range(16))
ORIGIN = "https://shop.example"


def refused(f, reason):
    try:
        f()
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise AssertionError("accepted; %s expected" % reason)


def request(origin=ORIGIN, issued=1000, expires=2000, algs=(2, 1)):
    o = origin.encode() if isinstance(origin, str) else origin
    return (QID + struct.pack(">H", len(o)) + o + bytes(32) + struct.pack(">QQH", issued, expires, len(algs))
            + b"".join(struct.pack(">H", x) for x in algs))


def test_origin_not_utf8_refused():
    refused(lambda: a.parse_sign_in_request(request(origin=b"https://\xff\xfe.example")), "Utf8")


def test_sign_in_request_variants_refused():
    refused(lambda: a.parse_sign_in_request(request(algs=(2, 0))), "AlgIds")
    refused(lambda: a.parse_sign_in_request(request(algs=(2, 2))), "AlgIds")
    refused(lambda: a.parse_sign_in_request(request(algs=())), "AlgCount")
    refused(lambda: a.parse_sign_in_request(request(expires=1000)), "Validity")
    refused(lambda: a.parse_sign_in_request(request(expires=1000 + 86401)), "Validity")
    refused(lambda: a.parse_sign_in_request(request(origin="https://shop.example/path")), "RelayNotOrigin")
    refused(lambda: a.parse_sign_in_request(request(origin="http://shop.example")), "RelayNotHttps")
    refused(lambda: a.parse_sign_in_request(request() + b"\x00"), "Trailing")
    for bad in ("\u202e", "\u2066", "\u200b", "\u3164", "\ufe0f", "\u034f"):
        refused(lambda: a.parse_sign_in_request(request(origin="https://shop%s.example" % bad)), "OriginText")


def test_honest_sign_in_request_accepted():
    r = a.parse_sign_in_request(request(expires=1000 + 86400, algs=(3, 2, 1, 9, 10, 11, 12, 13)))
    assert r["algs"][0] == 3 and r["origin"] == ORIGIN
    a.parse_sign_in_request(request(origin="https://a.example:8443"))


def test_parts_and_history_refused_and_accepted():
    part = lambda status, alg, data: QID + bytes([status]) + struct.pack(">H", alg) + b"\x00\x01" + struct.pack(">H", len(data)) + data
    refused(lambda: a.parse_sign_in_part(part(0, 0, b"x")), "PartStatus")
    refused(lambda: a.parse_sign_in_part(part(0, 1, b"")), "PartStatus")
    refused(lambda: a.parse_sign_in_part(part(1, 0, b"x")), "PartStatus")
    a.parse_sign_in_part(part(0, 1, b"x"))
    a.parse_sign_in_part(part(1, 0, b""))
    entry = lambda txid, t: txid + b"\x00" + struct.pack(">IQQQ", 5, t, 1, 0)
    page = lambda *es: QID + b"\x00" + struct.pack(">QQH", 10, 0, len(es)) + b"".join(es)
    refused(lambda: a.parse_history_answer(page(entry(bytes(32), 20))), "Txids")
    refused(lambda: a.parse_history_answer(page(entry(b"\x01" * 32, 20), entry(b"\x01" * 32, 19))), "Txids")
    refused(lambda: a.parse_history_answer(page(entry(b"\x01" * 32, 9))), "Order")
    refused(lambda: a.parse_history_answer(page(entry(b"\x01" * 32, 19), entry(b"\x02" * 32, 20))), "Order")
    a.parse_history_answer(page(entry(b"\x01" * 32, 20), entry(b"\x02" * 32, 20), entry(b"\x03" * 32, 10)))


if __name__ == "__main__":
    tests = [f for n, f in sorted(globals().items()) if n.startswith("test_")]
    for t in tests:
        t()
    print("access_ref refusals: %d tests pass" % len(tests))
