"""Session state machine of docs/CONNECT.md §5, independent of the Rust core.

Each side holds its current epoch and the one before the last switch; each
epoch has a send chain and a receive chain with its stored skipped keys.
Replays a run written by core/examples/gen_session.rs: every frame a side
sends is derived here from the side's own send chain and compared, and
every delivery is decided here (opened in which epoch, or refused, and
what it does) and compared with the outcome the core reported. In a run
whose wallet set `lifecycle` (its `caps`) the wallet confirms the pairing
before the app asks for a payment, and the app withdraws requests that are
pending, answered and not yet received (§6.7): the wallet's record of
requests decides what each does and whether a request that arrives later is
refused. A Revoke that opens under the previous epoch, or under the current
one with a key stored for an id before it, stays unread and leaves the
session as it was until an "end" step, which may come only once no other
frame waits under the current epoch's next 65 ids or a stored one; the side
sends nothing more (§5.4).

python -I session_ref.py runs.json
"""
import importlib.util
import json
import os
import sys

from cryptography.exceptions import InvalidTag

_spec = importlib.util.spec_from_file_location(
    "connect_ref", os.path.join(os.path.dirname(os.path.abspath(__file__)), "connect_ref.py"))
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)
H, HKDF, hkdf_expand, aead, aead_open = ref.H, ref.HKDF, ref.hkdf_expand, ref.aead, ref.aead_open
u32, u64, block, unblock, FRAME = ref.u32, ref.u64, ref.block, ref.unblock, ref.FRAME

MAX_SKIP = 64                       # §5.2
SEEN = {"skipped ahead": 0, "opened from store": 0, "store full": 0, "beyond window": 0,
        "withdrawn while pending": 0, "withdrawn once answered": 0, "withdrawn before received": 0,
        "refused after its withdrawal": 0, "pairing confirmed": 0,
        "revoked in the previous epoch": 0, "revoked past an unread id": 0, "result read before the end": 0,
        "offer again after a revoke": 0}
WITHDRAWN = {"withdrawn": "withdrawn while pending", "answered": "withdrawn once answered",
             "unseen": "withdrawn before received"}


def frame_id(mb, e, n):             # §5.2
    return hkdf_expand(mb, b"id" + u32(e) + u64(n), 16)


def chain_step(ck):                 # §5.2: (next chain key, message key)
    out = HKDF(ck, b"", b"zeconnect/v1/msg", 64)
    return out[:32], out[32:]


class Chain:
    def __init__(self, e, ck, mb):
        self.e, self.ck, self.mb, self.n = e, ck, mb, 0
        self.skipped = {}           # id -> message key, oldest first

    def seal(self, ty, body):
        mid = frame_id(self.mb, self.e, self.n)
        self.ck, mk = chain_step(self.ck)
        self.n += 1
        return mid, mk

    def kept(self):
        return self.ck, self.n, dict(self.skipped)

    def unread(self, kept):
        self.ck, self.n, self.skipped = kept

    def open(self, mid, frame):
        """Plaintext, or None with the chain unchanged."""
        if mid in self.skipped:
            pt = try_open(self.skipped[mid], mid, frame)
            if pt is not None:
                del self.skipped[mid]
                SEEN["opened from store"] += 1
            return pt
        ck, passed = self.ck, []
        for k in range(MAX_SKIP + 1):          # the next id and up to 64 ahead
            n = self.n + k
            nid = frame_id(self.mb, self.e, n)
            ck, mk = chain_step(ck)
            if nid == mid:
                pt = try_open(mk, mid, frame)
                if pt is None:
                    return None
                for pid, pmk in passed:
                    self.skipped[pid] = pmk
                SEEN["skipped ahead"] += bool(passed)
                while len(self.skipped) > MAX_SKIP:
                    del self.skipped[next(iter(self.skipped))]
                    SEEN["store full"] += 1
                self.ck, self.n = ck, n + 1
                return pt
            passed.append((nid, mk))
        for k in range(MAX_SKIP + 1, 4 * MAX_SKIP):   # coverage only: an id further ahead
            if frame_id(self.mb, self.e, self.n + k) == mid:
                SEEN["beyond window"] += 1
                break
        return None


def try_open(mk, mid, frame):
    try:
        return aead_open(mk, 0, b"\x01" + mid, frame)
    except InvalidTag:
        return None


class Epoch:
    def __init__(self, e, root, role):          # §5.1
        out = HKDF(root, b"", b"zeconnect/v1/epoch", 128)
        aw, wa = Chain(e, out[0:32], out[64:96]), Chain(e, out[32:64], out[96:128])
        self.e = e
        self.send, self.recv = (aw, wa) if role == "app" else (wa, aw)


class Side:
    def __init__(self, role, root, caps):
        self.role, self.root, self.caps = role, root, caps
        self.sent, self.requests = ref.SentRecord(), ref.WalletRequests()   # the app's; the wallet's
        self.lifecycle = bool(caps & ref.CAP_LIFECYCLE)
        self.confirmed = not self.lifecycle     # the app: a frame of the wallet's opened
        self.first = self.lifecycle             # the wallet: no frame sent yet
        self.ending = None                      # the id of a Revoke that stays unread
        self.queries = {}                       # open queries: query id -> request id (§6.4)
        self.cur, self.prev = Epoch(0, root, role), None
        self.revoked = False
        self.rekey_seed = None      # the outstanding RekeyOffer's key seed
        self.sent_accept = None     # (H(pkR), ctR) while the previous epoch is kept for copies

    def seal_in(self, ep, ty, body):
        mid, mk = ep.send.seal(ty, body)
        return mid, aead(mk, 0, b"\x01" + mid, block(FRAME - 16, bytes([ty]) + body))

    def switch(self, ss, accepted):               # §5.3
        self.root = HKDF(self.root, ss, b"zeconnect/v1/rekey", 32)
        old, self.cur = self.cur, Epoch(self.cur.e + 1, self.root, self.role)
        if accepted is None:
            old.send = None
        self.prev, self.rekey_seed, self.sent_accept = old, None, accepted

    def wipe(self):                               # §5.4
        self.revoked, self.cur, self.prev, self.rekey_seed, self.sent_accept = True, None, None, None, None

    def send(self, s):
        assert not self.revoked
        assert self.ending is None, "SendWhileEnding"
        ty, draws = s["type"], [bytes.fromhex(d) for d in s["draws"]]
        ref.direction_rules(ty, self.role)
        if self.role == "wallet":
            assert not self.first or ty in (0x19, 0x20), "ConfirmFirst"
            self.first = False
        if ty == 0x30:
            if self.rekey_seed is None:
                assert [len(d) for d in draws] == [32], "offer draws"
                self.rekey_seed = draws[0]
            else:
                assert draws == [], "a re-sent offer draws nothing"
            body = ref.xwing_public(self.rekey_seed)
        elif ty == 0x19:
            ref.parse_pairing_confirmed(b"", self.caps)
            body = b""
        elif ty == 0x20:
            if self.role == "wallet":
                self.requests.revoke(sent=True)
            body = b""
        else:
            body = None
        ep = self.cur
        if ty == 0x20 and self.sent_accept is not None and self.prev is not None and self.prev.send is not None:
            ep = self.prev                        # §5.4
        if body is not None:
            mid, frame = self.seal_in(ep, ty, body)
            assert (mid.hex(), frame.hex()) == (s["id"], s["frame"]), "frame of type %#x" % ty
        else:
            mid, mk = ep.send.seal(ty, None)
            assert mid.hex() == s["id"], "id of type %#x" % ty
            pt = try_open(mk, mid, bytes.fromhex(s["frame"]))
            assert pt is not None and unblock(pt)[0] == ty, "frame of type %#x" % ty
            self.sent_body(ty, unblock(pt)[1:])
        if ty == 0x20:
            self.wipe()

    def sent_body(self, ty, body):
        """The rules a request, a withdrawal or a result keeps when sent."""
        if ty == 0x10:
            assert self.confirmed, "NotConfirmed"
            self.sent.send(ref.parse_payment_request(body, self.caps)[0])
        elif ty == 0x18:
            self.sent.withdraw(ref.parse_request_withdraw(body, self.caps))
        elif ty == 0x11:
            request_id, status, _, _ = ref.parse_payment_result(body)
            self.requests.answer(request_id, status)
        elif ty == 0x12:
            assert self.caps & ref.CAP_QUERIES, "QueriesUnsupported"
            assert self.sent.may_query(body[16:]), "UnknownRequest"
            self.open_query(body)
        elif ty == 0x13:
            query_id, request_id, state = ref.parse_request_status_answer(body, False, self.caps)[:3]
            assert self.queries.pop(query_id, None) == request_id, "AnswerMismatch"
            self.requests.state_rules(request_id, state)
            if state == 6:
                self.requests.see(request_id)

    def open_query(self, body):
        """§6.4: at most 16 open queries; another forgets the oldest."""
        assert len(body) == 32 and body[:16] not in self.queries, "DuplicateQuery"
        self.queries[body[:16]] = body[16:]
        if len(self.queries) > 16:
            del self.queries[next(iter(self.queries))]

    def received_request(self, ty, body):
        """The wallet's outcome for a 0x10 or 0x18 body (§6.2 rule 11, §6.7)."""
        if ty == 0x10:
            request_id = ref.parse_payment_request(body, self.caps)[0]
            unseen = request_id in self.requests.unseen
            try:
                self.requests.receive(request_id)
            except AssertionError as e:
                assert str(e) == "DuplicateRequest"
                SEEN["refused after its withdrawal"] += unseen
                return "Malformed"
            return "request"
        what = self.requests.withdraw(ref.parse_request_withdraw(body, self.caps))
        SEEN[WITHDRAWN[what]] += 1
        return ref.WITHDRAW_OUTCOME[what]

    def receive(self, s):
        """(outcome as the core names it, reply frame or None)."""
        if self.revoked:
            return "Revoked", None
        mid, frame = bytes.fromhex(s["id"]), bytes.fromhex(s["frame"])
        chain = self.cur.recv
        kept, pt = chain.kept(), chain.open(mid, frame)
        in_prev = pt is None and self.prev is not None
        if in_prev:
            chain = self.prev.recv
            kept, pt = chain.kept(), chain.open(mid, frame)
        if pt is None:
            return "Crypto", None
        body = unblock(pt)
        ty, body = body[0], body[1:]
        if ty == 0x20:                            # §5.4
            assert body == b""
            self.requests.revoke(sent=False)
            if in_prev or chain.skipped:
                chain.unread(kept)
                self.ending = mid
                SEEN["revoked in the previous epoch" if in_prev else "revoked past an unread id"] += 1
                return "ending", None
            self.wipe()
            return "revoked", None
        if not in_prev:
            # the peer has moved to this epoch: copies are no longer needed
            if self.prev is not None:
                self.prev.send = None
            self.sent_accept = None
        again, self.confirmed = self.confirmed, True
        if ty == 0x19:
            if self.role == "wallet":
                return "WrongDirection", None
            ref.parse_pairing_confirmed(body, self.caps)
            SEEN["pairing confirmed"] += not again
            return ("ignored" if again else "confirmed"), None
        if ty == 0x30 and self.ending is not None:
            SEEN["offer again after a revoke"] += in_prev and self.sent_accept is not None
            return "ignored", None                # §5.4: it has no answer
        if in_prev and ty == 0x30:
            if self.sent_accept is not None and H(body) == self.sent_accept[0]:
                return "rekeyed %d reply" % self.cur.e, self.seal_in(self.prev, 0x31, self.sent_accept[1])
            return "ignored", None
        if in_prev and ty == 0x31:
            return "ignored", None
        if ty in (0x10, 0x12, 0x18):
            if self.role == "app":
                return "WrongDirection", None
            if ty == 0x12:
                assert self.caps & ref.CAP_QUERIES, "QueriesUnsupported"
                self.open_query(body)
                got = "other"
            else:
                got = self.received_request(ty, body)
            # §5.4 has W answer and sign nothing now, and does not say whether
            # the host still hears of what it read
            return (got if self.ending is None else got + "|ignored"), None
        if ty == 0x11:
            if self.role == "wallet":
                return "WrongDirection", None
            self.sent.answered(ref.parse_payment_result(body)[0])
            SEEN["result read before the end"] += self.ending is not None
            return "result", None
        if ty == 0x13:
            if self.role == "wallet":
                return "WrongDirection", None
            query_id, request_id, state, txid = ref.parse_request_status_answer(body, False, self.caps)[:4]
            assert self.queries.pop(query_id, None) == request_id, "AnswerMismatch"
            return ("other" if self.sent.told(request_id, state, txid) else "ignored"), None
        if ty == 0x30:
            assert self.role == "app" or not self.first, "ConfirmFirst"
            if self.role == "wallet" and self.rekey_seed is not None:
                return "ignored", None            # the wallet wins the tie
            draws = [bytes.fromhex(d) for d in s["draws"]]
            assert [len(d) for d in draws] == [64], "accept draws"
            ss, ct = ref.xwing_encaps(body, draws[0])
            reply = self.seal_in(self.cur, 0x31, ct)
            self.switch(ss, (H(body), ct))
            return "rekeyed %d reply" % self.cur.e, reply
        if ty == 0x31:
            if self.rekey_seed is None:
                return "State", None
            self.switch(ref.xwing_decaps(body, self.rekey_seed), None)
            return "rekeyed %d -" % self.cur.e, None
        return "Malformed", None

    def end(self, waiting):
        """§5.4: the deletion an unread Revoke asks for, once no other frame
        waits under the current epoch's next MAX_SKIP + 1 ids or a stored one."""
        assert self.ending is not None and not self.revoked, "EndWithoutRevoke"
        chain = self.cur.recv
        ids = {frame_id(chain.mb, chain.e, chain.n + k).hex() for k in range(MAX_SKIP + 1)}
        ids |= {i.hex() for i in chain.skipped}
        assert not (ids - {self.ending.hex()}) & waiting, "EndedEarly"
        self.wipe()


def check_run(r):
    root, caps = bytes.fromhex(r["root"]), r["caps"]
    sides = {"app": Side("app", root, caps), "wallet": Side("wallet", root, caps)}
    waiting = set()                 # ids of frames at the mailbox
    for n, s in enumerate(r["steps"]):
        side = sides[s["side"]]
        if s["op"] == "send":
            side.send(s)
            waiting.add(s["id"])
        elif s["op"] == "lost":
            waiting.discard(s["id"])
        elif s["op"] == "end":
            side.end(waiting)
        elif s["op"] == "deliver":
            got, reply = side.receive(s)
            assert s["outcome"] in got.split("|"), "step %d: %s here, %s in the core" % (n, got, s["outcome"])
            want = s.get("reply")
            have = None if reply is None else {"id": reply[0].hex(), "frame": reply[1].hex()}
            assert have == want, "step %d: reply differs" % n
            if have is not None:
                waiting.add(have["id"])


def main():
    runs = json.load(open(sys.argv[1]))["runs"]
    for k, r in enumerate(runs):
        try:
            check_run(r)
        except AssertionError as e:
            sys.exit("run %d: %s" % (k, e))
    print("session runs: %d ok, %d steps; %s" % (len(runs), sum(len(r["steps"]) for r in runs),
                                                ", ".join("%s %d" % kv for kv in SEEN.items())))
    assert all(SEEN.values()), "a case the runs never reached"


if __name__ == "__main__":
    main()
