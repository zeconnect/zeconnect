"""connect_ref.py's rules for memos (CONNECT §6.2 rule 6) and the request
lifecycle (§6.7, §5.4, SWAP §2) on hand-made bodies and sessions, and the same
in session_ref.py's replay: each refusal for its named rule, and an honest
case beside it accepted. Run by
diff/run.sh: python -I test_connect_ref.py."""

import base64
import importlib.util
import json
import os
import struct


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


r, machine = load("connect_ref"), load("session_ref")

UA = "utest1nf0harxqvfu447fy9nlzeq5chr6e2dy3nztaemvumdkprrurm0hpnvlq0748y8jykkrn0gjtplm3x7cnqx9kvc8rvveltregwugr6q85"
PLAIN = r.CAP_MULTI_RECIPIENT | r.CAP_NU63 | r.CAP_QUERIES | r.CAP_SWAPS
CAPS = PLAIN | r.CAP_LIFECYCLE
MAX = 10**8
END = 1_800_000_000
BOUNDS = (1, 2**63, 2**64 - 1)
RID, OTHER = bytes(range(16)), bytes(range(1, 17))
SWAP = (7, "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2", "Ana")
TXID = "ab" * 32


def refused(f, reason):
    try:
        f()
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise AssertionError("accepted; %s expected" % reason)


def uri(memo=None, message=None, extra=""):
    out = "zcash:%s?amount=0.001" % UA
    if memo is not None:
        out += "&memo=" + base64.urlsafe_b64encode(memo).decode().rstrip("=")
    if message is not None:
        out += "&message=" + message
    return out + extra


def pays(u):
    return r.request_rules(u, 1, CAPS, 0, MAX)


def memo_of(m):
    return pays(uri(m))[0].memo


# ---------------------------------------------------------------- memos (§6.2 rule 6)

def test_memo_text_is_exposed_with_the_message():
    for text in ("hi", "Rent\nMay", "\nhi\n", " hi", "Zo\u00eb \u2713", "\U0001f469\u200d\U0001f4bb", "\u0645\u200f", "\U0010fffd"):
        assert memo_of(text.encode()) == text
        assert memo_of(text.encode() + b"\x00") == text
        assert memo_of(text.encode().ljust(512, b"\x00")) == text
    p = pays(uri(b"rent", "for%20May"))[0]
    assert p == (UA, 100_000, None, "for May", "rent", False)
    p = pays(uri())[0]
    assert (p.message, p.memo) == (None, None)
    assert pays(uri(message=""))[0].message is None
    both = pays(uri(b"one", extra="&address.1=%s&amount.1=0.002&memo.1=dHdv&message.1=m" % UA))
    assert [(p.memo, p.message) for p in both] == [("one", None), ("two", "m")]


def test_no_memo_and_empty_text_are_none():
    for m in (b"", b"\x00", bytes(512), b"\xf6", b"\xf6\x00", b"\xf6" + bytes(511)):
        assert memo_of(m) is None, m[:4]


def test_memo_of_another_form_refused():
    for m in (b"\xf5", b"\xf6\x01", b"\xf6" + bytes(510) + b"\x01", b"\xf7", b"\xfe" + bytes(511), b"\xff", b"\xffhi"):
        refused(lambda: pays(uri(m)), "MemoForm")
    for m in (b"\xc3", b"\x80", b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"a\xff", b"a" * 511 + b"\xc3"):
        refused(lambda: pays(uri(m)), "MemoUtf8")


def test_memo_characters():
    for c in [0x00, 0x09, 0x0B, 0x0D, 0x1F, 0x7F, 0x85, 0x9F, 0xAD, 0x180E, 0x200B, 0x2028, 0x2029, 0x202A, 0x202E, 0x2060,
              0x2065, 0x206A, 0x206F, 0x3164, 0xFE0F, 0xFEFF, 0xFFA0, 0xFFF0, 0xFFFB, 0xE0000, 0xE0080, 0xE0100, 0xE0FFF]:
        refused(lambda: pays(uri(("a%sb" % chr(c)).encode())), "MemoControl")
    refused(lambda: pays(uri(b"\x00hi")), "MemoControl")
    for c in [0x0A, 0x20, 0x7E, 0xA0, 0x061C, 0x200C, 0x200D, 0x200E, 0x200F, 0x2027, 0x202F, 0x205F, 0x2070,
              0x2800, 0xFFEF, 0xFFFC, 0xDFFFF, 0xE1000]:
        assert memo_of(("a%sb" % chr(c)).encode()) == "a%sb" % chr(c)
    for blank in ("\n", " ", "\u3000\n", "\u200d", "\u2800"):
        refused(lambda: pays(uri(blank.encode())), "MemoBlank")
    refused(lambda: pays(uri(message="%20")), "LabelBlank")
    # the line feed is the memo's alone
    refused(lambda: pays(uri(message="a%0Ab")), "LabelControl")
    refused(lambda: pays(uri(extra="&label=a%0Ab")), "LabelControl")


def test_shown_text_vectors():
    v = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core", "tests", "vectors", "shown-text.json")))
    # every character by itself between two letters: barred as the ranges say
    barred = {c for lo, hi in v["always_barred"] + v["variation_selectors"] for c in range(lo, hi + 1)}
    for c in range(0x110000):
        if not 0xD800 <= c <= 0xDFFF:
            assert bool(r.BARRED.search("a%sb" % chr(c))) == (c in barred), hex(c)

    def passes(f, *args):
        try:
            f(*args)
            return True
        except AssertionError:
            return False
    for c in v["cases"]:
        t = c["text"]
        got = (passes(r.shown_text_rules, t), passes(r.shown_name_rules, t), passes(r.memo_text, t.encode()))
        assert got == (c["characters"], c["name"], c["memo"]), (c["why"], got)


def test_memo_size():
    assert memo_of(b"a" * 512) == "a" * 512
    refused(lambda: pays(uri(b"a" * 513)), "ZIP321 memo over 512 bytes")
    refused(lambda: pays(uri(b"a" * 512 + b"\x00")), "ZIP321 memo over 512 bytes")


def test_memo_has_one_spelling():
    assert pays(uri(extra="&memo=aGk"))[0].memo == "hi"
    for v in ("aGl", "aGn", "AB", "aGk=", "aGk%3D", "aG+k", "a"):
        refused(lambda: pays(uri(extra="&memo=" + v)), "ZIP321 memo")


def test_one_bad_memo_refuses_the_whole_request():
    second = "&address.1=%s&amount.1=0.002&memo.1=" % UA
    refused(lambda: pays(uri(b"ok", extra=second + "_w")), "MemoForm")
    refused(lambda: pays(uri(b"\xff", extra=second + "aGk")), "MemoForm")
    assert len(pays(uri(b"ok", extra=second + "aGk"))) == 2


# ---------------------------------------------------------------- expires (§6.7)

def bodies(caps, expires):
    """The payment request and the swap request (no `owed`) with this end."""
    owed = None if expires is None else ""
    return (r.payment_request(RID, uri(), caps, expires), r.swap_request(RID, *SWAP, MAX, caps, expires, owed))


def parsed(k, body, caps):
    return r.parse_payment_request(body, caps) if k == 0 else r.parse_swap_request(body, MAX, caps)


def test_expires_and_owed_end_the_requests():
    for e in BOUNDS:
        for k, body in enumerate(bodies(CAPS, e)):
            end = e.to_bytes(8, "big") + b"\x00\x00" * k
            assert body == bodies(PLAIN, None)[k] + end
            assert parsed(k, body, CAPS)[2 if k == 0 else 5] == e
    for k, body in enumerate(bodies(PLAIN, None)):
        assert parsed(k, body, PLAIN)[-1] is None


def test_expires_refusals():
    refused(lambda: r.payment_request(RID, uri(), CAPS, 0), "ExpiresZero")
    refused(lambda: r.swap_request(RID, *SWAP, MAX, CAPS, 0, ""), "ExpiresZero")
    refused(lambda: r.payment_request(RID, uri(), CAPS), "ExpiresField")
    refused(lambda: r.swap_request(RID, *SWAP, MAX, CAPS), "ExpiresField")
    refused(lambda: r.payment_request(RID, uri(), PLAIN, END), "ExpiresField")
    refused(lambda: r.swap_request(RID, *SWAP, MAX, PLAIN, END), "ExpiresField")
    refused(lambda: r.swap_request(RID, *SWAP, MAX, CAPS, END), "LifecycleField")
    refused(lambda: r.swap_request(RID, *SWAP, MAX, PLAIN, None, ""), "LifecycleField")
    trailing = ("request length", "swap request length")
    for k, bare in enumerate(bodies(PLAIN, None)):
        owed = b"\x00\x00" * k
        refused(lambda: parsed(k, bare + bytes(8) + owed, CAPS), "ExpiresZero")
        refused(lambda: parsed(k, bare, CAPS), "ExpiresField")
        refused(lambda: parsed(k, bare + b"\x01" * 7, CAPS), "ExpiresField")
        refused(lambda: parsed(k, bare + b"\x01" * 8 + owed + b"\x00", CAPS), trailing[k])
        refused(lambda: parsed(k, bare + b"\x01" * 8 + owed, PLAIN), trailing[k])
        parsed(k, bare + b"\x01" * 8 + owed, CAPS)
    refused(lambda: parsed(1, bodies(PLAIN, None)[1] + b"\x01" * 8, CAPS), "short str16")


GOOD_DECIMALS = ("1", "0.1", "1.0", "10", "0.000001", "100.50", "9" * 40, "0." + "0" * 37 + "1")
BAD_DECIMALS = ("0", "0.0", "00", "00.1", "01", "1.", ".1", ".", "1.0.0", "1,5", "+1", "-1", "1e3", " 1", "1\n", "\u0661", "0x1",
                "0." + "0" * 38)


def test_owed_and_quoted_are_decimal_amounts():
    owed = lambda t: r.parse_swap_request(r.swap_request(RID, *SWAP, MAX, CAPS, END, ""), MAX, CAPS)[-1] == "" and \
        r.swap_request(RID, *SWAP, MAX, CAPS, END, t)
    quoted = lambda t, st=0: r.swap_result(RID, st, bytes.fromhex(TXID), "p", "a", "", "", "", CAPS, t)
    for t in GOOD_DECIMALS + ("",):
        assert r.parse_swap_request(owed(t), MAX, CAPS)[-1] == t
        assert r.parse_swap_result(quoted(t), CAPS)[-1] == t
    for t in BAD_DECIMALS:
        refused(lambda: owed(t), "Swap(owed)")
        refused(lambda: quoted(t), "Swap(quoted)")
        refused(lambda: r.parse_swap_request(owed("")[:-2] + r.str16(t), MAX, CAPS), "Swap(owed)")
        refused(lambda: r.parse_swap_result(quoted("")[:-2] + r.str16(t), CAPS), "Swap(quoted)")
    for t in ("1" * 41, "0." + "0" * 38 + "1"):
        assert len(t) == 41
        refused(lambda: owed(t), "Swap(owed length)")
        refused(lambda: quoted(t, 3), "Swap(quoted length)")
    none = lambda q: r.swap_result(RID, 2, bytes(32), "", "", "", "", "no", CAPS, q)
    assert r.parse_swap_result(none(""), CAPS)[-1] == ""
    refused(lambda: none("1"), "SwapDetailsWithoutDeposit")
    bare = r.swap_result(RID, 0, bytes.fromhex(TXID), "p", "a", "", "", "", PLAIN)
    assert r.parse_swap_result(bare, PLAIN)[-1] is None
    refused(lambda: r.parse_swap_result(bare, CAPS), "short str16")
    refused(lambda: r.parse_swap_result(quoted("1"), PLAIN), "swap result length")


# ---------------------------------------------------------------- status answers (§6.4, §6.7)

def test_status_answer_fields():
    T, Z = bytes.fromhex(TXID), bytes(32)
    full, empty = ("p", "a", "m", "ref", "1.5"), ("",) * 5

    def answer(state, swap, details, caps=CAPS):
        txid, height = (T if state in (0, 3, 4, 5) else Z), (9 if state == 4 else 0)
        body = r.request_status_answer(RID, OTHER, state, txid, height, swap, caps, details)
        assert r.parse_request_status_answer(body, swap, caps) == (RID, OTHER, state, txid, height, details)
        return body

    for state in range(8):
        for swap in (False, True):
            answer(state, swap, empty)
            if swap and state in (0, 3, 4, 5):
                answer(state, swap, full)
                answer(state, swap, ("p", "a", "", "", ""))
                refused(lambda: answer(state, swap, ("", "a", "", "", "")), "Swap(provider)")
                refused(lambda: answer(state, swap, ("p", "", "", "", "1")), "Swap(deposit address)")
                refused(lambda: answer(state, swap, ("", "", "", "", "1")), "Swap(provider)")
                refused(lambda: answer(state, swap, ("p", "a", "", "", "0")), "Swap(quoted)")
            else:
                refused(lambda: answer(state, swap, full), "DetailsWithoutDeposit")
                refused(lambda: answer(state, swap, ("", "", "", "", "1")), "DetailsWithoutDeposit")
            if state < 7:
                bare = answer(state, swap, r.NO_DETAILS, PLAIN)
                refused(lambda: r.parse_request_status_answer(bare, swap, CAPS), "short str16")
                refused(lambda: r.parse_request_status_answer(bare + bytes(10), swap, PLAIN), "answer length")
    refused(lambda: answer(7, False, r.NO_DETAILS, PLAIN), "WaitingWithoutLifecycle")
    refused(lambda: r.request_status_answer(RID, OTHER, 7, T, 0, False, CAPS, empty), "TxidWithoutTransaction")
    refused(lambda: r.request_status_answer(RID, OTHER, 7, Z, 9, False, CAPS, empty), "HeightRule")
    refused(lambda: r.request_status_answer(RID, OTHER, 8, Z, 0, False, CAPS, empty), "UnknownRequestState")


# ---------------------------------------------------------------- withdrawal (§6.7)

def test_withdraw_body_and_capability():
    assert r.parse_request_withdraw(r.request_withdraw(RID), CAPS) == RID
    refused(lambda: r.parse_request_withdraw(RID, PLAIN), "LifecycleUnsupported")
    for b in (b"", RID[:15], RID + b"\x00"):
        refused(lambda: r.parse_request_withdraw(b, CAPS), "withdraw length")
    hello = r.wallet_hello("W", 0, CAPS, 0)
    assert hello[-4:] == struct.pack(">I", CAPS) and len(hello) == len(r.wallet_hello("W", 0, PLAIN, 0))
    refused(lambda: r.wallet_hello("W", 0, 1 << 9, 0), "UnknownCap")
    refused(lambda: r.wallet_hello("W", 0, CAPS & ~r.CAP_QUERIES, 0), "LifecycleNeedsQueries")
    r.wallet_hello("W", 0, r.CAP_LIFECYCLE | r.CAP_QUERIES, 0)
    r.parse_pairing_confirmed(b"", CAPS)
    refused(lambda: r.parse_pairing_confirmed(b"", PLAIN), "LifecycleUnsupported")
    refused(lambda: r.parse_pairing_confirmed(b"\x00", CAPS), "confirmed length")


def test_wallet_record_of_each_case():
    w = r.WalletRequests()
    for rid in (1, 2, 3):
        w.receive(rid)
    assert w.withdraw(1) == "withdrawn" and w.withdraw(1) == "withdrawn"       # sent again
    refused(lambda: w.sign(1), "SignedAfterWithdraw")
    for status in (0, 3):
        refused(lambda: w.answer(1, status), "WithdrawnStatus")
    w.answer(1, 2)
    assert w.withdraw(1) == "answered"
    w.sign(2)
    assert w.withdraw(2) == "signing"
    w.answer(2, 0)
    w.answer(3, 1)
    assert w.withdraw(3) == "answered"
    assert w.withdraw(4) == "unseen" and w.withdraw(4) == "unseen"
    refused(lambda: w.receive(4), "DuplicateRequest")
    refused(lambda: w.answer(4, 2), "UnknownRequest")
    refused(lambda: w.state_rules(4, 3), "StateForUnseen")
    refused(lambda: w.state_rules(3, 6), "UnknownForReceived")
    w.state_rules(4, 6)
    w.receive(5)
    w.state_rules(5, 7)
    w.receive(7)
    w.withdraw(7)
    for state in (1, 2):                              # before its result is sent
        w.state_rules(7, state)
    for state in (0, 3, 6, 7):
        refused(lambda: w.state_rules(7, state), "StateForWithdrawn")
    w.answer(7, 1)                                    # declined before the withdrawal came
    w.sign(5)
    for rid in (5, 3, 4, 9):                          # being signed, answered, unseen, unknown
        refused(lambda: w.state_rules(rid, 7), "WaitingNotPending")
    refused(lambda: w.revoke(sent=True), "RevokeWithPending")
    w.answer(5, 3)
    w.receive(6)
    w.revoke(sent=False)
    refused(lambda: w.sign(6), "SignedAfterRevoke")
    w.answer(6, 2)


def test_wallet_record_is_bounded():
    w = r.WalletRequests()
    w.withdraw("x")
    for k in range(1023):
        w.withdraw(k)
    refused(lambda: w.receive("x"), "DuplicateRequest")
    w.withdraw(1023)                                  # the 1024 newer ids push it out
    assert len(w.recent) == len(w.unseen) == 1024
    w.receive("x")
    refused(lambda: w.receive(1), "DuplicateRequest")
    w = r.WalletRequests()
    for k in range(1024):
        w.receive(k)
    refused(lambda: w.receive("y"), "PendingLimit")
    w.withdraw(0)                                     # still pending until its result
    refused(lambda: w.receive("y"), "PendingLimit")
    w.answer(0, 2)
    w.receive("y")


# ---------------------------------------------------------------- whole sessions

ROOT, CODE_KEY = bytes([1]) * 32, bytes([2]) * 32


def session(steps, caps=CAPS, confirm=True, returned=False):
    """Replays `steps` with each frame sealed in epoch 0, behind a
    PairingConfirmed when the wallet set `lifecycle`."""
    ep = r.epoch(ROOT)
    if confirm and caps & r.CAP_LIFECYCLE:
        steps = [CONFIRMED()] + steps
    for s in steps:
        rid = bytes.fromhex(s.get("request_id", ""))
        details = [s.get(n) for n in r.DETAILS] if caps & r.CAP_LIFECYCLE else r.NO_DETAILS
        if s["type"] in (0x19, 0x20):
            body = b""
        elif s["type"] == 0x10:
            s.update(uri=uri(b"rent"), labels=[None], code=r.request_code(CODE_KEY, rid))
            tail = b"" if s.get("expires") is None else r.u64(s["expires"])
            body = rid + r.str16(s["uri"]) + tail
        elif s["type"] == 0x16:
            s.update(zip(("zat", "asset", "recipient", "label"), SWAP))
            if s.get("expires"):
                s.setdefault("owed", "1.5")
            body = r.swap_request(rid, *SWAP, MAX, caps, s.get("expires"), s.get("owed"))
        elif s["type"] == 0x18:
            body = rid
        elif s["type"] == 0x11:
            body = r.payment_result(rid, s["status"], bytes.fromhex(s["txid"]), s["reason"])
        elif s["type"] == 0x17:
            names = ("provider", "deposit_address", "deposit_memo", "reference")
            built = s["status"] in (0, 3)
            s.update({n: "x" if built else "" for n in names})
            if caps & r.CAP_LIFECYCLE:
                s["quoted"] = "1.4" if built else ""
            body = r.swap_result(rid, s["status"], bytes.fromhex(s["txid"]), *(s[n] for n in names), s["reason"], caps, s.get("quoted"))
        elif s["type"] == 0x12:
            body = r.request_status_query(bytes.fromhex(s["query_id"]), rid)
        else:
            details = [d or "" for d in details] if caps & r.CAP_LIFECYCLE else details
            s.update(zip(r.DETAILS, details))
            body = r.request_status_answer(bytes.fromhex(s["query_id"]), rid, s["state"], bytes.fromhex(s["txid"]), s["height"],
                                           any(details), caps, details)
        mid, mk = ep["aw" if s["from"] == "app" else "wa"].next(0)
        s.update(body=body.hex(), id=mid.hex(), frame=r.session_frame(mk, mid, s["type"], body).hex())
    i = {"network": 1, "caps": caps, "max_payments": 0, "max_zat": MAX}
    r.check_requests(steps)
    r.check_step_rules(i, steps)
    r.check_session(i, ROOT, CODE_KEY, steps, returned)


def CONFIRMED(**kw):
    return {"type": 0x19, "from": "wallet", **kw}


def ask(ty=0x10, rid=RID, **kw):
    return {"type": ty, "from": "app", "request_id": rid.hex(), "expires": END, **kw}


def take_back(outcome, rid=RID, **kw):
    return {"type": 0x18, "from": "app", "request_id": rid.hex(), "outcome": outcome, **kw}


def result(status, ty=0x11, rid=RID, **kw):
    txid = TXID if status in (0, 3) else "00" * 32
    return {"type": ty, "from": "wallet", "request_id": rid.hex(), "status": status, "txid": txid, "reason": "", **kw}


def query(state, rid=RID, q="11" * 16, **details):
    txid = TXID if state in (0, 3, 4, 5) else "00" * 32
    return [{"type": 0x12, "from": "app", "request_id": rid.hex(), "query_id": q},
            {"type": 0x13, "from": "wallet", "request_id": rid.hex(), "query_id": q, "state": state, "txid": txid,
             "height": 9 if state == 4 else 0, **details}]


KINDS = ((0x10, 0x11), (0x16, 0x17))                  # a payment and a swap


def test_sessions_accepted():
    for req, res in KINDS:
        session([ask(req), take_back("withdraw"), result(2, res)] + query(2))
        session([ask(req), take_back("withdraw"), take_back("withdraw"), result(2, res)])
        for status in (0, 3):
            session([ask(req), take_back("withdraw", signing=True), result(status, res)])
        session([ask(req), result(1, res, delivered=False), take_back("ignored")] + query(1))
        session([ask(req, delivered=False), take_back("ignored")] + query(6))
        session([ask(req), take_back(None, delivered=False), result(0, res)])
        for e in BOUNDS:
            session([ask(req, expires=e), result(0, res)])
        session([ask(req, expires=None), result(0, res)], PLAIN)
        # waiting, then withdrawn, then answered
        session([ask(req)] + query(7) + [take_back("withdraw")] + query(2, q="22" * 16) + [result(2, res)])
        session([{"type": 0x20, "from": "wallet"}], confirm=False)     # declined on W
        # the return of §2.2 confirms the pairing, and so does any frame of W's
        session([ask(req), CONFIRMED(), result(0, res)], confirm=False, returned=True)
        session([CONFIRMED(delivered=False), CONFIRMED(), ask(req), result(0, res)], confirm=False)
        session([ask(req), result(1, res), {"type": 0x20, "from": "wallet"}])
        session([ask(req), {"type": 0x20, "from": "app"}])
    details = {n: "x" for n in r.DETAILS[:4]}
    session([ask(0x16), result(0, 0x17)] + query(4, quoted="1.4", **details))
    session([ask(0x16), result(0, 0x17)] + query(4, quoted="1.40", **details))
    session([ask(0x16), result(3, 0x17)] + query(5))      # W no longer holds them


def test_sessions_refused():
    for req, res in KINDS:
        for status in (0, 3):
            refused(lambda: session([ask(req), take_back("withdraw"), result(status, res)]), "WithdrawnStatus")
        session([ask(req), take_back("withdraw"), result(1, res)])
        refused(lambda: session([ask(req), take_back("ignored"), result(2, res)]), "WithdrawOutcome")
        refused(lambda: session([ask(req, delivered=False), take_back("withdraw")]), "WithdrawOutcome")
        refused(lambda: session([ask(req), result(1, res, delivered=False), take_back("withdraw")]), "WithdrawOutcome")
        # A withdraws only a request of its own that has no result
        refused(lambda: session([ask(req), result(2, res), take_back("ignored")]), "UnknownRequest")
        refused(lambda: session([ask(req), take_back("ignored", rid=OTHER)]), "UnknownRequest")
        refused(lambda: session([ask(req, delivered=False), take_back("ignored")] + query(3)), "StateForUnseen")
        refused(lambda: session([ask(req)] + query(6)), "UnknownForReceived")
        for state in (6, 7):
            refused(lambda: session([ask(req), take_back("withdraw")] + query(state)), "StateForWithdrawn")
        refused(lambda: session([ask(req), take_back("withdraw", **{"from": "wallet"})]), "WrongDirection")
        refused(lambda: session([ask(req, expires=None), take_back("withdraw")], PLAIN), "LifecycleUnsupported")
        refused(lambda: session([ask(req)], confirm=False), "NotConfirmed")
        refused(lambda: session([CONFIRMED(delivered=False), ask(req)], confirm=False), "NotConfirmed")
        refused(lambda: session([ask(req), result(2, res)], confirm=False, returned=True), "ConfirmFirst")
        refused(lambda: session([ask(req), result(2, res)] + query(7)), "WaitingNotPending")
        refused(lambda: session([ask(req), take_back("withdraw", signing=True)] + query(7)), "WaitingNotPending")
        refused(lambda: session([ask(req), {"type": 0x20, "from": "wallet"}]), "RevokeWithPending")
    refused(lambda: session([CONFIRMED()], PLAIN), "LifecycleUnsupported")
    refused(lambda: session([CONFIRMED(**{"from": "app"})], confirm=False), "WrongDirection")
    details = {n: "x" for n in r.DETAILS[:4]}
    refused(lambda: session([ask(0x16), result(0, 0x17)] + query(4, quoted="1.5", **details)), "SecondDetails")
    refused(lambda: session([ask(0x16), result(0, 0x17)] + query(4, quoted="1.4", **{**details, "reference": ""})), "SecondDetails")
    refused(lambda: session([ask(0x10), result(0)] + query(4, quoted="1.4", **details)), "DetailsWithoutDeposit")


# ---------------------------------------------------------------- the session machine

SEED, ESEED = bytes([3]) * 32, bytes([4]) * 64        # of the one rekey a run makes
OFFER_KEY = r.xwing_public(SEED)
SS, CT = r.xwing_encaps(OFFER_KEY, ESEED)


def run(moves, caps=CAPS, confirm=True):
    """A session_ref run of `moves`: ("send", side, type, body) seals the
    side's next frame in epoch 0, or in epoch 1 with a fifth item 1;
    ("deliver", k, outcome) hands frame k to the other side; ("rekey", k)
    has the wallet accept the app's offer, frame k, its accept the next
    frame, and ("rekey", k, "app") the app accept the wallet's; ("lost", k);
    ("end", side). A PairingConfirmed the app opened comes first."""
    root = [ROOT, r.HKDF(ROOT, SS, b"zeconnect/v1/rekey", 32)]
    eps, steps, frames = [r.epoch(x) for x in root], [], []

    def seal(side, ty, body, e=0):
        mid, mk = eps[e]["aw" if side == "app" else "wa"].next(e)
        frame = {"id": mid.hex(), "frame": r.session_frame(mk, mid, ty, body).hex()}
        frames.append((("wallet" if side == "app" else "app"), frame))
        return frame

    if confirm:
        mid, mk = eps[0]["wa"].next(0)
        c = {"id": mid.hex(), "frame": r.session_frame(mk, mid, 0x19, b"").hex()}
        steps = [{"op": "send", "side": "wallet", "type": 0x19, "draws": [], **c},
                 {"op": "deliver", "side": "app", "outcome": "confirmed", "draws": [], **c}]
    for m in moves:
        if m[0] == "send":
            again = any(x["op"] == "send" and x["side"] == m[1] and x["type"] == 0x30 for x in steps)
            draws = [SEED.hex()] if m[2] == 0x30 and not again else []
            steps.append({"op": "send", "side": m[1], "type": m[2], "draws": draws, **seal(*m[1:])})
        elif m[0] == "rekey":
            side = (m + ("wallet",))[2]
            steps.append({"op": "deliver", "side": side, "outcome": "rekeyed 1 reply", "draws": [ESEED.hex()],
                          **frames[m[1]][1], "reply": seal(side, 0x31, CT)})
        elif m[0] == "lost":
            steps.append({"op": "lost", "side": frames[m[1]][0], "id": frames[m[1]][1]["id"]})
        elif m[0] == "end":
            steps.append({"op": "end", "side": m[1]})
        else:
            side, f = frames[m[1]]
            steps.append({"op": "deliver", "side": side, "outcome": m[2], "draws": [], **f})
    machine.check_run({"root": ROOT.hex(), "caps": caps, "steps": steps})


def request(rid):
    return ("send", "app", 0x10, r.payment_request(rid, uri(), CAPS, END))


def answer(status, e=0):
    return ("send", "wallet", 0x11, r.payment_result(RID, status, bytes.fromhex(TXID) if status == 0 else bytes(32), ""), e)


def test_session_machine_revoke_behind_a_rekey():
    # the wallet accepts the app's rekey, answers in epoch 1 and revokes in
    # epoch 0, which the app may not have left (§5.3, §5.4)
    revoke = ("send", "wallet", 0x20, b"")
    sent = [request(RID), ("deliver", 0, "request"), ("send", "app", 0x30, OFFER_KEY), ("rekey", 1), answer(0, 1), revoke]
    # frames: 0 request, 1 offer, 2 accept, 3 result in epoch 1, 4 revoke in epoch 0
    opened = sent + [("deliver", 2, "rekeyed 1 -"), ("deliver", 4, "ending")]
    run(opened + [("deliver", 3, "result"), ("end", "app"), ("deliver", 3, "Revoked")])
    refused(lambda: run(opened + [("end", "app")]), "EndedEarly")
    refused(lambda: run(opened + [("send", "app", 0x18, RID, 1)]), "SendWhileEnding")
    refused(lambda: run(opened[:-1] + [("end", "app")]), "EndWithoutRevoke")
    refused(lambda: run(sent + [("deliver", 2, "rekeyed 1 -"), ("deliver", 4, "revoked")]), "step 9: ending here")
    # read in order there is nothing left to wait for
    run(sent + [("deliver", 2, "rekeyed 1 -"), ("deliver", 3, "result"), ("deliver", 4, "ending"), ("end", "app")])
    # read before the accept, it waits for that and for what follows it
    run(sent + [("deliver", 4, "ending"), ("deliver", 2, "rekeyed 1 -"), ("deliver", 3, "result"), ("deliver", 4, "ending"),
                ("end", "app")])
    refused(lambda: run(sent + [("deliver", 4, "ending"), ("end", "app")]), "EndedEarly")
    # under the receiver's current epoch, with nothing before it unread, it ends the session at once
    run([("send", "app", 0x20, b""), ("deliver", 0, "revoked")])
    # W answers what is pending first
    refused(lambda: run([request(RID), ("deliver", 0, "request"), revoke]), "RevokeWithPending")
    run([request(RID), ("deliver", 0, "request"), answer(2), revoke, ("deliver", 1, "result"), ("deliver", 2, "revoked")])


def test_session_machine_revoke_past_an_unread_id():
    # one epoch: the poll reads the Revoke, frame 2, and came too early for the result, frame 1
    sent = [request(RID), ("deliver", 0, "request"), answer(0), ("send", "wallet", 0x20, b"")]
    run(sent + [("deliver", 2, "ending"), ("deliver", 1, "result"), ("end", "app")])
    run(sent + [("deliver", 2, "ending"), ("deliver", 2, "ending"), ("deliver", 1, "result"), ("deliver", 2, "revoked")])
    run(sent + [("lost", 1), ("deliver", 2, "ending"), ("end", "app")])
    refused(lambda: run(sent + [("deliver", 2, "ending"), ("end", "app")]), "EndedEarly")
    refused(lambda: run(sent + [("deliver", 2, "revoked")]), "step 6: ending here")
    refused(lambda: run(sent + [("deliver", 2, "ending"), ("send", "app", 0x18, RID)]), "SendWhileEnding")


def test_session_machine_confirmed_once():
    # any frame of the wallet's confirms the pairing: a PairingConfirmed after one says nothing new
    again = ("send", "wallet", 0x19, b"")
    run([again, again, ("deliver", 1, "ignored"), ("deliver", 0, "ignored")])
    run([again, again, ("deliver", 1, "confirmed"), ("deliver", 0, "ignored")], confirm=False)
    refused(lambda: run([again, again, ("deliver", 1, "confirmed"), ("deliver", 0, "confirmed")], confirm=False), "step 3: ignored here")


def test_session_machine_reads_the_window_before_the_end():
    # epoch 1 holds `gap` frames the directory lost, then the result
    revoke = ("send", "wallet", 0x20, b"")
    begin = [request(RID), ("deliver", 0, "request"), ("send", "app", 0x30, OFFER_KEY), ("rekey", 1)]
    opened = lambda gap: begin + [("send", "wallet", 0x30, OFFER_KEY, 1)] * gap + [answer(0, 1), revoke] + \
        [("lost", 3 + k) for k in range(gap)] + [("deliver", 2, "rekeyed 1 -"), ("deliver", 4 + gap, "ending")]
    for gap in (1, 64):
        refused(lambda: run(opened(gap) + [("end", "app")]), "EndedEarly")
        run(opened(gap) + [("deliver", 3 + gap, "result"), ("end", "app")])
    run(opened(65) + [("end", "app")])                # beyond the 65 ids
    # a second result, inside the window only once the first moved it on
    second = begin + [("send", "wallet", 0x30, OFFER_KEY, 1)] * 65 + [answer(0, 1), revoke] + \
        [("lost", 3 + k) for k in range(65) if k != 10] + [("deliver", 2, "rekeyed 1 -"), ("deliver", 69, "ending")]
    refused(lambda: run(second + [("end", "app")]), "EndedEarly")
    refused(lambda: run(second + [("deliver", 13, "ignored"), ("end", "app")]), "EndedEarly")
    run(second + [("deliver", 13, "ignored"), ("deliver", 68, "result"), ("end", "app")])


def test_session_machine_wallet_reads_and_answers_nothing():
    # the app is the accepter: its request waits in epoch 1, its Revoke in epoch 0
    ask_later = ("send", "app", 0x10, r.payment_request(RID, uri(), CAPS, END), 1)
    begin = [("send", "wallet", 0x30, OFFER_KEY), ("rekey", 0, "app"), ask_later, ("send", "app", 0x20, b""),
             ("deliver", 1, "rekeyed 1 -"), ("deliver", 3, "ending")]
    refused(lambda: run(begin + [("end", "wallet")]), "EndedEarly")
    for outcome in ("request", "ignored"):
        run(begin + [("deliver", 2, outcome), ("end", "wallet")])
        refused(lambda: run(begin + [("deliver", 2, outcome), answer(2, 1)]), "SendWhileEnding")
    refused(lambda: run(begin + [("deliver", 2, "Malformed")]), "step 8: request|ignored here")


def test_session_machine_status_queries():
    q = lambda n: bytes([n]) * 16
    query_of = lambda n, rid=RID: ("send", "app", 0x12, q(n) + rid)
    told = lambda n, state, txid=bytes(32), h=0: ("send", "wallet", 0x13, r.request_status_answer(
        q(n), RID, state, txid, h, False, CAPS, ("",) * 5))
    asked = [request(RID), ("deliver", 0, "request"), query_of(1), ("deliver", 1, "other"), told(1, 7)]
    run(asked + [("deliver", 2, "other")])
    # sealed while waiting, read behind the result: ignored
    late = asked + [answer(1), ("deliver", 3, "result")]
    run(late + [("deliver", 2, "ignored")])
    refused(lambda: run(late + [("deliver", 2, "other")]), "step 9: ignored here")
    # the same behind an answer that named a txid
    T = bytes.fromhex(TXID)
    two = asked + [query_of(2), ("deliver", 3, "other"), told(2, 4, T, 9), ("deliver", 4, "other")]
    run(two + [("deliver", 2, "ignored")])
    refused(lambda: run(asked + [("deliver", 2, "other"), told(1, 7)]), "AnswerMismatch")
    refused(lambda: run([request(RID), query_of(1, OTHER)]), "UnknownRequest")


def test_session_machine_confirms_first():
    confirm = ("send", "wallet", 0x19, b"")
    refused(lambda: run([request(RID)], confirm=False), "NotConfirmed")
    refused(lambda: run([confirm, request(RID)], confirm=False), "NotConfirmed")
    run([confirm, ("deliver", 0, "confirmed"), request(RID), ("deliver", 1, "request")], confirm=False)
    run([confirm, ("deliver", 0, "ignored")])         # a second one
    refused(lambda: run([("send", "wallet", 0x30, OFFER_KEY)], confirm=False), "ConfirmFirst")
    refused(lambda: run([("send", "app", 0x30, OFFER_KEY), ("rekey", 0)], confirm=False), "ConfirmFirst")
    run([("send", "wallet", 0x20, b""), ("deliver", 0, "revoked")], confirm=False)     # declined on W
    refused(lambda: run([("send", "app", 0x19, b"")]), "WrongDirection")
    refused(lambda: run([confirm], PLAIN, confirm=False), "LifecycleUnsupported")


def test_session_machine_withdrawals():
    withdraw = lambda rid: ("send", "app", 0x18, rid)
    pending = [request(RID), ("deliver", 0, "request"), withdraw(RID), ("deliver", 1, "withdraw")]
    run(pending + [answer(2), ("deliver", 2, "result")])
    run(pending + [answer(1), ("deliver", 2, "result")])
    # the result and the withdrawal cross
    crossed = [request(RID), ("deliver", 0, "request"), answer(1), withdraw(RID), ("deliver", 2, "ignored")]
    run(crossed + [("deliver", 1, "result")])
    # the withdrawal arrives first; the request behind it is refused
    before = [request(RID), withdraw(RID), ("deliver", 1, "ignored")]
    run(before + [("deliver", 0, "Malformed"), request(OTHER), ("deliver", 2, "request")])
    refused(lambda: run(before + [("deliver", 0, "request")]), "step 5: Malformed here")
    refused(lambda: run([request(RID), withdraw(OTHER)]), "UnknownRequest")
    refused(lambda: run([withdraw(RID)]), "UnknownRequest")
    # the wrong direction, sealed by the wallet or delivered to the app
    refused(lambda: run([("send", "wallet", 0x18, RID)]), "WrongDirection")
    app = machine.Side("app", ROOT, CAPS)
    mid, mk = r.epoch(ROOT)["wa"].next(0)
    f = {"id": mid.hex(), "frame": r.session_frame(mk, mid, 0x18, RID).hex()}
    assert app.receive(f) == ("WrongDirection", None)


if __name__ == "__main__":
    tests = [f for n, f in sorted(globals().items()) if n.startswith("test_")]
    for t in tests:
        t()
    print("connect_ref memos and request lifecycle: %d tests pass" % len(tests))
