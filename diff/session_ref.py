"""Session state machine of docs/CONNECT.md §5, independent of the Rust core.

Each side holds its current epoch and the one before the last switch; each
epoch has a send chain and a receive chain with its stored skipped keys.
Replays a run written by core/examples/gen_session.rs: every frame a side
sends is derived here from the side's own send chain and compared, and
every delivery is decided here (opened in which epoch, or refused, and
what it does) and compared with the outcome the core reported.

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
SEEN = {"skipped ahead": 0, "opened from store": 0, "store full": 0, "beyond window": 0}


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
    def __init__(self, role, root):
        self.role, self.root = role, root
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
        ty, draws = s["type"], [bytes.fromhex(d) for d in s["draws"]]
        if ty == 0x30:
            if self.rekey_seed is None:
                assert [len(d) for d in draws] == [32], "offer draws"
                self.rekey_seed = draws[0]
            else:
                assert draws == [], "a re-sent offer draws nothing"
            body = ref.xwing_public(self.rekey_seed)
        elif ty == 0x20:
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
        if ty == 0x20:
            self.wipe()

    def receive(self, s):
        """(outcome as the core names it, reply frame or None)."""
        if self.revoked:
            return "Revoked", None
        mid, frame = bytes.fromhex(s["id"]), bytes.fromhex(s["frame"])
        pt, in_prev = self.cur.recv.open(mid, frame), False
        if pt is None and self.prev is not None:
            pt, in_prev = self.prev.recv.open(mid, frame), True
        if pt is None:
            return "Crypto", None
        if not in_prev:
            # the peer has moved to this epoch: copies are no longer needed
            if self.prev is not None:
                self.prev.send = None
            self.sent_accept = None
        body = unblock(pt)
        ty, body = body[0], body[1:]
        if ty == 0x20:
            assert body == b""
            self.wipe()
            return "revoked", None
        if in_prev and ty == 0x30:
            if self.sent_accept is not None and H(body) == self.sent_accept[0]:
                return "rekeyed %d reply" % self.cur.e, self.seal_in(self.prev, 0x31, self.sent_accept[1])
            return "ignored", None
        if in_prev and ty == 0x31:
            return "ignored", None
        if ty == 0x10:
            return ("request" if self.role == "wallet" else "WrongDirection"), None
        if ty == 0x11:
            return ("result" if self.role == "app" else "WrongDirection"), None
        if ty == 0x30:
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


def check_run(r):
    root = bytes.fromhex(r["root"])
    sides = {"app": Side("app", root), "wallet": Side("wallet", root)}
    for n, s in enumerate(r["steps"]):
        side = sides[s["side"]]
        if s["op"] == "send":
            side.send(s)
        elif s["op"] == "deliver":
            got, reply = side.receive(s)
            assert got == s["outcome"], "step %d: %s here, %s in the core" % (n, got, s["outcome"])
            want = s.get("reply")
            have = None if reply is None else {"id": reply[0].hex(), "frame": reply[1].hex()}
            assert have == want, "step %d: reply differs" % n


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
