"""URI differential lane: mutated PaymentRequest URIs decided by
diff/connect_ref.py's ZIP 321 grammar and §6.2 rules and by the Rust core
(core/examples/check_uris.rs) must get the same verdict.

python -I uri_fuzz.py make vectors.json cases.jsonl <count>
python -I uri_fuzz.py check cases.jsonl verdicts.txt
"""
import importlib.util
import json
import os
import random
import sys

_spec = importlib.util.spec_from_file_location(
    "connect_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "connect_ref.py"))
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

# tokens that each reach one rule of ZIP 321 or §6.2
TOKENS = [
    "&amount=", "&amount=1", "&amount=0", "&amount=.5", "&amount=5.", "&amount=1,5", "&amount=0.000000001",
    "&amount=21000000", "&amount=21000000.00000001", "&amount=%31", "&amount=050", "&amount=00.500",
    "&amount.01=1", "&amount.0=1", "&amount.10000=1", "&amount.9999=1", "&amount.1=1", "&label.1=x",
    "&label=", "&label=a+b", "&label=a%2Bb", "&label=%ZZ", "&label=%C3", "&label=a/b", "&label=a?b",
    "&label=a%20b", "&label=%E2%80%AE", "&message=hi", "&message=", "&message=a%0Ab", "&memo=", "&memo=AA",
    "&memo=A", "&memo=AA==", "&memo=" + "A" * 684, "&memo=" + "A" * 688, "&memo=a+b", "&req-x=1", "&req-x",
    "&x-y=1", "&x", "&x=a%ZZ", "&x=a b", "&9x=1", "&=", "&&", "&", "#frag", "&%61mount=1", "&Amount=1",
    "&address=", "&address.1=", "&req-asset=AA", "&message.1=hi", "&memo.1=AA",
]
FIELDS = ("uri", "network", "caps", "max_payments", "max_zat")


def honest(vectors):
    """(uri, network, caps, max_payments, max_zat) of every request in the vectors."""
    out = []
    for c in vectors["cases"]:
        i = c["inputs"]
        for s in c["session"]:
            if s["type"] == 0x10:
                out.append((s["uri"], i["network"], i["caps"], i["max_payments"], i["max_zat"]))
    return out


def mutate(rng, uri, others):
    k = rng.randrange(8)
    if k < 3:
        return uri + rng.choice(TOKENS)
    if k == 3:
        at = rng.randrange(len(uri) + 1)
        return uri[:at] + rng.choice(TOKENS)[1:] + uri[at:]
    if k == 4 and len(uri) > 7:
        at = rng.randrange(6, len(uri))
        return uri[:at] + uri[at + 1:]
    if k == 5:
        head, _, q = uri.partition("?")
        parts = q.split("&")
        rng.shuffle(parts)
        return head + "?" + "&".join(parts)
    if k == 6:
        # a parameter of another honest request, or of this one again
        o = rng.choice(others).partition("?")[2].split("&")
        return uri + "&" + rng.choice(o)
    at = rng.randrange(6, len(uri) + 1)
    return uri[:at] + chr(rng.choice([0x25, 0x2B, 0x3D, 0x26, 0x2E, 0x30, 0x41, 0x7E, 0xE9])) + uri[at:]


UA_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core", "tests", "vectors", "ua-revisions.json")


def payees():
    """Per network, addresses §6.2 rule 1 decides: Sapling-only ones it
    refuses and an Orchard+Sapling UA it accepts."""
    ua = {(a["name"], a["network"]): a["address"] for a in json.load(open(UA_VECTORS))["addresses"]}
    names = ("sapling address", "r0 p2pkh+sapling", "r2 sapling", "r2 sapling+orchard, expiry height")
    return {net: [ua[(nm, net)] for nm in names] for net in (0, 1, 2)}


def make(vec_path, out_path, n):
    base = honest(json.load(open(vec_path)))
    uris = [b[0] for b in base]
    extra = payees()
    rng = random.Random(0x321)
    with open(out_path, "w") as f:
        for b in base:
            f.write(json.dumps(dict(zip(FIELDS, b))) + "\n")
            for t in TOKENS:                          # every token once on every request
                f.write(json.dumps(dict(zip(FIELDS, (b[0] + t,) + b[1:]))) + "\n")
            # rule 7: the same request to a wallet without nu63
            f.write(json.dumps(dict(zip(FIELDS, (b[0], b[1], b[2] & ~ref.CAP_NU63) + b[3:]))) + "\n")
            # rule 1: one more payee, Sapling-only or Orchard+Sapling
            for a in extra[b[1]]:
                f.write(json.dumps(dict(zip(FIELDS, (b[0] + "&address.9=%s&amount.9=0.00000001" % a,) + b[1:]))) + "\n")
        for _ in range(n):
            uri, *ctx = rng.choice(base)
            for _ in range(1 + rng.randrange(3)):
                uri = mutate(rng, uri, uris)
            f.write(json.dumps(dict(zip(FIELDS, [uri] + ctx))) + "\n")


def verdict(c):
    try:
        ref.request_rules(c["uri"], c["network"], c["caps"], c["max_payments"], c["max_zat"])
        return "ok", ""
    except (AssertionError, ValueError) as e:
        return "refused", str(e)[:60]


def check(cases_path, rust_path):
    cases = [json.loads(l) for l in open(cases_path)]
    rust = open(rust_path).read().split("\n")[:len(cases)]
    assert len(rust) == len(cases), "verdict count"
    bad, accepted = [], 0
    for c, r in zip(cases, rust):
        py, why = verdict(c)
        rs = "ok" if r == "ok" else "refused"
        accepted += rs == "ok"
        if py != rs:
            bad.append((c["uri"][-120:], "python %s %s" % (py, why), "rust %s" % r))
    for b in bad[:12]:
        print(*b, sep="\n  ")
    print("uri cases: %d, accepted by both %d, disagreements %d" % (len(cases), accepted, len(bad)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    else:
        check(sys.argv[2], sys.argv[3])
