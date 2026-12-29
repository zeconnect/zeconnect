"""URI differential lane: mutated PaymentRequest URIs decided by
diff/connect_ref.py's ZIP 321 grammar and §6.2 rules and by the Rust core
(core/examples/check_uris.rs) must get the same verdict: accepted, or refused
with the same error.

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
    # rule 6: memos of each ZIP 302 form, in base64url
    "&memo=aGk", "&memo=aGkAAA", "&memo=YQpi", "&memo=YQ1i", "&memo=YQBi", "&memo=YeKAi2I", "&memo=w6nwn5iA",
    "&memo=9g", "&memo=9gA", "&memo=9gE", "&memo=9QA", "&memo=9wA", "&memo=_w", "&memo=w6k", "&memo=ww", "&memo=9JCAgA",
    "&memo=7aCA", "&memo=" + "YWFh" * 170 + "YWE", "&memo=" + "YWFh" * 171, "&memo.1=_w", "&memo.1=YQ1i",
    # rule 8: blank text, invisible characters, and variation selectors in and out of place
    "&label=%20", "&label=%E3%85%A4", "&label=%E2%9D%A4%EF%B8%8F", "&label=Ana%EF%B8%8F", "&message=%E2%80%8D",
    "&message=%E8%91%9B%F3%A0%84%80", "&message=a%CD%8F", "&memo=Cg", "&memo=IA",
    "&memo=aGl", "&memo=AB",                          # unused bits of the last character set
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
    """Every address of ua-revisions.json, by the network it is checked on."""
    v = json.load(open(UA_VECTORS))
    return {net: [a["address"] for a in v["addresses"] if a["network"] == net] for net in (0, 1, 2)}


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
            # rules 1 and 2: one more payee, of every kind
            for a in extra[b[1]]:
                f.write(json.dumps(dict(zip(FIELDS, (b[0] + "&address.9=%s&amount.9=0.00000001" % a,) + b[1:]))) + "\n")
        # every address as the only payee, plain, with a memo, with no value,
        # with whitespace beside it and in the other case
        for net, addrs in extra.items():
            for a in addrs:
                for uri in ("zcash:%s?amount=1", "zcash:?address=%s&amount=1", "zcash:%s?amount=1&memo=AA",
                            "zcash:%s?amount=0", "zcash:%s", "zcash: %s?amount=1", "zcash:%s\n", "zcash:?address=%s%%20&amount=1"):
                    for x in (a, a.swapcase()):
                        f.write(json.dumps(dict(zip(FIELDS, (uri % x, net, 3, 0, 10**9)))) + "\n")
        for _ in range(n):
            uri, *ctx = rng.choice(base)
            for _ in range(1 + rng.randrange(3)):
                uri = mutate(rng, uri, uris)
            f.write(json.dumps(dict(zip(FIELDS, [uri] + ctx))) + "\n")


# connect_ref's refusals by their first word, as the core's error prints.
# The core's Malformed and Memo texts name its own parsing step and are not
# compared.
ERRORS = {
    "NotShielded": "NotShielded", "WrongNetwork": "WrongNetwork", "OrchardNeedsNu63": "OrchardNeedsNu63",
    "MultiRecipientUnsupported": "MultiRecipientUnsupported",
    "AmountMissing": 'Amount("missing amount")', "AmountZero": 'Amount("zero amount")',
    "AmountOverMax": 'Amount("total above limit")',
    "LabelLength": 'Label("length")', "LabelControl": 'Label("control character")', "LabelBlank": 'Label("blank")',
    "MemoForm": "Memo", "MemoUtf8": "Memo", "MemoControl": "Memo", "MemoBlank": "Memo",
}


def verdict(c):
    """"ok" and each payee's kind, t for transparent and o for Orchard, or the refusal as the core names it; and connect_ref's reason."""
    try:
        pays = ref.request_rules(c["uri"], c["network"], c["caps"], c["max_payments"], c["max_zat"])
        return "ok " + "".join("t" if p.public else "o" for p in pays), ""
    except ref.Zip321 as e:
        return "TooLarge" if str(e) == "ZIP321 TooLarge" else "Malformed", str(e)[:60]
    except AssertionError as e:
        word = str(e).replace(":", " ").split(" ")[0]
        if word == "TooManyPayments":
            return "TooManyPayments { max: %d }" % c["max_payments"], str(e)[:60]
        return ERRORS.get(word, "unnamed"), str(e)[:60]


def check(cases_path, rust_path):
    cases = [json.loads(l) for l in open(cases_path)]
    rust = open(rust_path).read().split("\n")[:len(cases)]
    assert len(rust) == len(cases), "verdict count"
    bad, seen, kinds = [], {}, {}
    for c, r in zip(cases, rust):
        py, why = verdict(c)
        rs = r.split("(")[0] if r.startswith(("Malformed(", "Memo(")) else r
        word = "ok" if rs.startswith("ok ") else rs
        seen[word] = seen.get(word, 0) + 1
        for kind in rs[3:] if word == "ok" else "":
            kinds[kind] = kinds.get(kind, 0) + 1
        if py != rs:
            bad.append((c["uri"][-120:], "python %s: %s" % (py, why), "rust %s" % r))
    for b in bad[:12]:
        print(*b, sep="\n  ")
    print("uri cases: %d, accepted by both %d, disagreements %d" % (len(cases), seen.get("ok", 0), len(bad)))
    print("  " + ", ".join("%s %d" % kv for kv in sorted(seen.items())))
    print("  payees accepted: " + ", ".join("%s %d" % kv for kv in sorted(kinds.items())))
    missing = [e for e in ERRORS.values() if e not in seen] + [k for k in "ot" if k not in kinds]
    assert not missing, "no case reaches %s" % missing
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    else:
        check(sys.argv[2], sys.argv[3])
