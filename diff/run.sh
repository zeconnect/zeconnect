#!/usr/bin/env bash
# Differential lane: the Rust core and diff/connect_ref.py (an independent
# implementation from docs/CONNECT.md) must agree on every byte.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
venv=${ZECONNECT_DIFF_VENV:-$root/diff/.venv}
[ -x "$venv/bin/python" ] || python3 -m venv "$venv"
"$venv/bin/pip" install -q -r "$root/diff/requirements.txt"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
n=${1:-64}
(cd "$root/core" && cargo run -q --example gen_vectors -- "$n") > "$tmp/v.json"
"$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/v.json" "$root/core/tests/vectors/xwing-draft06.json" \
  "$root/core/tests/vectors/txid-order.json" "$root/core/tests/vectors/ua-revisions.json" \
  "$root/core/tests/vectors/link-prefix.json" "$root/core/tests/vectors/offer-urls.json"
"$venv/bin/python" -I "$root/diff/connect_ref.py" "$root/core/tests/vectors/connect-v1.json"
"$venv/bin/python" -I "$root/diff/test_connect_ref.py"
# Oblivious HTTP (§3.1): Rust client and gateway against diff/ohttp_ref.py,
# and the committed Python-made requests regenerate byte for byte.
(cd "$root/core" && cargo run -q --example gen_ohttp_vectors -- "$n") > "$tmp/ohttp.json"
"$venv/bin/python" -I "$root/diff/ohttp_ref.py" check "$tmp/ohttp.json"
"$venv/bin/python" -I "$root/diff/ohttp_ref.py" hpke "$root/core/tests/vectors/hpke-pq-a5.json"
"$venv/bin/python" -I "$root/diff/ohttp_ref.py" make "$tmp/ohttp-python.json" 6 >/dev/null
cmp "$tmp/ohttp-python.json" "$root/core/tests/vectors/ohttp-python.json"
echo "ohttp python vectors: regenerate identically"
python3 - "$tmp/ohttp.json" "$tmp/ohttp-bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); c = d["cases"][1]
c["enc_response"] = c["enc_response"][:-2] + ("00" if c["enc_response"][-2:] != "00" else "01")
json.dump(d, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/ohttp_ref.py" check "$tmp/ohttp-bad.json" 2>&1); then
  echo "control FAILED: altered ohttp response accepted"; exit 1
fi
case "$out" in
  *"response bytes"*) echo "control: altered ohttp response refused" ;;
  *) echo "control FAILED: refused for another reason: $out"; exit 1 ;;
esac
# control: one flipped byte in a frame must be caught
python3 - "$tmp/v.json" "$tmp/bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); f = d["cases"][0]["outputs"]["frame1"]
d["cases"][0]["outputs"]["frame1"] = f[:-2] + ("00" if f[-2:] != "00" else "01")
json.dump(d, open(sys.argv[2], "w"))
PY
if "$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/bad.json" >/dev/null 2>&1; then
  echo "control FAILED: corrupted vector accepted"; exit 1
fi
echo "control: corrupted vector refused"
# control: §6.2 rule 7 — an Orchard payee to a wallet without nu63 must be refused
python3 - "$tmp/v.json" "$tmp/nonu63.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
c = next(c for c in d["cases"] if c["inputs"]["caps"] & 2)
c["inputs"]["caps"] &= ~2
d["cases"] = [c]
json.dump(d, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/nonu63.json" 2>&1); then
  echo "control FAILED: Orchard payee accepted without nu63"; exit 1
fi
case "$out" in
  *OrchardNeedsNu63*) echo "control: Orchard payee without nu63 refused" ;;
  *) echo "control FAILED: refused for another reason: $out"; exit 1 ;;
esac
# controls: §6.2 rule 12 and §6.4 — the sent record the replay keeps: at most
# 1024 pending, and a status query only for a pending id or one of the last
# 1024 sent.
"$venv/bin/python" -I - "$root/diff" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import connect_ref as r
def refused(f, reason):
    try:
        f()
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise SystemExit("control FAILED: %s accepted" % reason)
ids = ["%032x" % i for i in range(1200)]
rec = r.SentRecord()
for i in ids[:1024]:
    rec.send(i)
refused(lambda: rec.send(ids[1024]), "PendingLimit")
rec.answered(ids[0])
rec.send(ids[1024])                      # one answered: room for one more
refused(lambda: rec.answered(ids[0]), "UnknownRequest")
rec = r.SentRecord()
rec.send(ids[0])                         # never answered
for i in ids[1:1101]:
    rec.send(i)
    rec.answered(i)
# 1101 sent: the last 1024 are ids[77:1101]
assert not rec.may_query(ids[76]), "an answered id past the last 1024 is refused"
assert rec.may_query(ids[77]) and rec.may_query(ids[1100]), "the last 1024 sent are asked about"
assert rec.may_query(ids[0]), "a pending id is asked about however old"
assert not rec.may_query(ids[1101]), "an id never sent is refused"
print("control: sent record holds 1024 pending and the last 1024 sent")
PY
# controls: §6.2 rule 3 and §6.1 — a zero amount and a max_zat outside
# 1..=21e14 are refused by the Python side, and the honest bounds pass.
"$venv/bin/python" -I - "$root/diff" "$root/core/tests/vectors/ua-revisions.json" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import connect_ref as r
a = "utest1e023ewr0kagkzcaglwsu5u8h3rattnps8w3ad4mt3k0uerk09v0umnyut6gkf44m9n0jhg63ju05dvpeq9escmp5y03ld27hnsfyrulf"
def refused(f, reason):
    try:
        f()
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise SystemExit("control FAILED: %s accepted" % reason)
refused(lambda: r.request_rules("zcash:%s?amount=0" % a, 1, r.CAP_MULTI_RECIPIENT | r.CAP_NU63, 0, 10**8), "AmountZero")
refused(lambda: r.request_rules("zcash:?address=%s&amount=0.00000001&address.1=%s&amount.1=0.0" % (a, a), 1, r.CAP_MULTI_RECIPIENT | r.CAP_NU63, 0, 10**8), "AmountZero")
r.request_rules("zcash:%s?amount=0.00000001" % a, 1, r.CAP_MULTI_RECIPIENT | r.CAP_NU63, 0, 10**8)
# §6.2 rule 1 (ZIP 219): Sapling-only payees refused at either index, with
# or without nu63; a UA with Orchard and Sapling receivers passes
import json
ua = {(x["name"], x["network"]): x["address"] for x in json.load(open(sys.argv[2]))["addresses"]}
caps = r.CAP_MULTI_RECIPIENT | r.CAP_NU63
for net in (0, 1, 2):
    o = ua[("r0 orchard", net)]
    for s in (ua[("sapling address", net)], ua[("r0 p2pkh+sapling", net)], ua[("r2 sapling", net)]):
        refused(lambda: r.request_rules("zcash:?address=%s&amount=0.001&address.1=%s&amount.1=0.002" % (o, s), net, caps, 0, 10**8), "NotShielded")
        for c in (caps, r.CAP_MULTI_RECIPIENT):
            refused(lambda: r.request_rules("zcash:?address=%s&amount=0.001&address.1=%s&amount.1=0.002" % (s, o), net, c, 0, 10**8), "NotShielded")
            refused(lambda: r.request_rules("zcash:%s?amount=0.001" % s, net, c, 0, 10**8), "NotShielded")
    both = ua[("r2 sapling+orchard, expiry height", net)]
    assert len(r.request_rules("zcash:?address=%s&amount=0.001&address.1=%s&amount.1=0.002" % (o, both), net, caps, 0, 10**8)) == 2
    refused(lambda: r.request_rules("zcash:%s?amount=0.001" % both, net, r.CAP_MULTI_RECIPIENT, 0, 10**8), "OrchardNeedsNu63")
print("control: Sapling-only payees refused on every network; Orchard+Sapling passes with nu63")
refused(lambda: r.app_hello("Test App", 0), "Amount(max_zat)")
refused(lambda: r.app_hello("Test App", r.MAX_MONEY_ZAT + 1), "Amount(max_zat)")
r.app_hello("Test App", 1); r.app_hello("Test App", r.MAX_MONEY_ZAT)
r.app_hello("Test App", 0, view_only=True)       # ACCESS §3, to a viewOnly wallet
refused(lambda: r.app_hello("Test App", r.MAX_MONEY_ZAT + 1, view_only=True), "Amount(max_zat)")
r.wallet_hello("W", 0, r.CAP_ACCESS | r.CAP_VIEW_ONLY, 0)
refused(lambda: r.wallet_hello("W", 0, 1 << 9, 0), "UnknownCap")
print("control: zero amount and max_zat out of range refused; bounds pass; view-only max_zat 0 passes")
for bad in ["A\u202eB", "A\u2028B", "A\nB"]:
    refused(lambda: r.wallet_hello(bad, 0, 0, 0), "LabelControl")
    refused(lambda: r.app_hello(bad, 1), "LabelControl")
    refused(lambda: r.offer_bytes(bytes(32), bytes(32), 1, "https://r", "https://o/", bytes(32), bad), "LabelControl")
    refused(lambda: r.payment_result(bytes(16), 2, bytes(32), bad), "LabelControl")
r.wallet_hello("Zo\u00eb \U0001f469\u200d\U0001f4bb", 0, 0, 0); r.payment_result(bytes(16), 2, bytes(32), "\u0645\u200f")
for bad in ["\u2800", " ", "\u200d"]:            # nothing to show: a name is refused, a reason is kept
    refused(lambda: r.wallet_hello(bad, 0, 0, 0), "LabelBlank")
    refused(lambda: r.app_hello(bad, 1), "LabelBlank")
    refused(lambda: r.offer_bytes(bytes(32), bytes(32), 1, "https://r", "https://o/", bytes(32), bad), "LabelBlank")
    r.payment_result(bytes(16), 2, bytes(32), bad)
print("control: shown peer strings with control, separator or override refused; honest text passes")
for bad in ["https://r.example/", "https://r.example/v1", "https://r.example?q=1", "https://r.example#f"]:
    refused(lambda: r.offer_bytes(bytes(32), bytes(32), 1, bad, "https://o/", bytes(32), "A"), "RelayNotOrigin")
r.offer_bytes(bytes(32), bytes(32), 1, "https://r.example:8443", "https://o.example/g", bytes(32), "A")
print("control: a relay with a path, query or fragment refused; an origin passes")
# §2 URL rule, in both fields; core/tests/encoding.rs offer_url_vectors holds the Rust side
ok = "https://o.example/g"
for bad, reason in [("http://r.example", "RelayNotHttps"), ("https://u@r.example", "RelayUserinfo"),
                    ("https://r.example:0", "RelayPort"), ("https://r.example:65536", "RelayPort"),
                    ("https://r.example:", "RelayPort"), ("https://:443", "RelayHost"), ("https://", "RelayHost"),
                    ("https://r.example\\@e", "RelayBackslash"), ("https://r .example", "RelayControl"),
                    ("https://r.example\u00a0", "RelayControl"), ("https://r.example\x7f", "RelayControl")]:
    refused(lambda: r.offer_bytes(bytes(32), bytes(32), 1, bad, ok, bytes(32), "A"), reason)
    refused(lambda: r.offer_bytes(bytes(32), bytes(32), 1, "https://r.example", bad + "/g" if reason != "RelayHost" else bad, bytes(32), "A"), reason)
r.offer_bytes(bytes(32), bytes(32), 1, "https://[::1]:1", "https://o.example:65535/g?x=1", bytes(32), "A")
print("control: relay and ohttp_relay outside the URL rule refused; honest URLs pass")
# §6.1 names: 1..=64 bytes; core/tests/encoding.rs hello_names_are_1_to_64_bytes holds the Rust side
for bad in ["", "a" * 65, "a" * 63 + "\u00e9"]:
    refused(lambda: r.wallet_hello(bad, 0, 0, 0), "NameLength")
    refused(lambda: r.app_hello(bad, 1), "NameLength")
for good in ["a", "a" * 64, "\u00e9" * 32]:
    r.wallet_hello(good, 0, 0, 0); r.app_hello(good, 1)
print("control: hello names of 0 and 65 bytes refused; 1 and 64 pass")
PY
# control: a URL verdict changed in offer-urls.json must be refused
python3 - "$root/core/tests/vectors/offer-urls.json" "$tmp/urls.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
c = next(c for c in v["cases"] if c["why"] == "userinfo"); c["ohttp_relay"] = True
json.dump(v, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/v.json" "$root/core/tests/vectors/xwing-draft06.json" \
  "$root/core/tests/vectors/txid-order.json" "$root/core/tests/vectors/ua-revisions.json" \
  "$root/core/tests/vectors/link-prefix.json" "$tmp/urls.json" 2>&1); then
  echo "control FAILED: a changed offer URL verdict accepted"; exit 1
fi
case "$out" in
  *"offer URL 'https://user@relay.example' as ohttp_relay"*) echo "control: changed offer URL verdict refused" ;;
  *) echo "control FAILED: offer URL vector refused for another reason: $out"; exit 1 ;;
esac
# controls: §6.3 — each must be refused by the Python side for the reason named.
# "body" edits reach the parser; field edits reach the builder.
result_control() { # name python-edit expected-reason
  python3 - "$tmp/v.json" "$tmp/res.json" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def step(status):
    for c in d["cases"]:
        for s in c["session"]:
            if s["type"] == 0x11 and s["status"] == status:
                d["cases"] = [c]
                return s
def body_status(s, v):
    s["body"] = s["body"][:32] + "%02x" % v + s["body"][34:]
exec(sys.argv[3])
json.dump(d, open(sys.argv[2], "w"))
PY
  if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/res.json" 2>&1); then
    echo "control FAILED: $1 accepted"; exit 1
  fi
  case "$out" in
    *"$3"*) echo "control: $1 refused" ;;
    *) echo "control FAILED: $1 refused for another reason: $out"; exit 1 ;;
  esac
}
result_control "result status 4 on the wire" 'body_status(step(3), 4)' UnknownStatus
result_control "result status 255 on the wire" 'body_status(step(3), 255)' UnknownStatus
result_control "result status 4 built" 's = step(3); s["status"] = 4' UnknownStatus
result_control "declined with a txid" 's = step(1); s["txid"] = "ab" * 32' TxidWithoutTransaction
result_control "not built with a txid on the wire" 'body_status(step(0), 2)' TxidWithoutTransaction
result_control "broadcast with no txid" 's = step(0); s["txid"] = "00" * 32' BroadcastNeedsTxid

# controls: §6.2 rule 8, §6.4, §6.5 — each refused by the Python side for the reason named.
# `find(type, pred)` keeps only the case holding the first matching step and returns it;
# `case()` is the case being searched, or the one kept.
step_control() { # name python-edit expected-reason
  python3 - "$tmp/v.json" "$tmp/q.json" "$2" <<'PY'
import json, struct, sys
d = json.load(open(sys.argv[1]))
CUR = None
def find(ty, pred=lambda s: True):
    global CUR
    for c in d["cases"]:
        CUR = c
        for s in c["session"]:
            if s["type"] == ty and pred(s):
                d["cases"] = [c]
                return s
    raise SystemExit("control found no step of type %#x" % ty)
def case():
    return CUR
def set_byte(s, at, v):
    s["body"] = s["body"][:2 * at] + "%02x" % v + s["body"][2 * at + 2:]
def in_doubt(s):
    """A result of status 3, a swap's with the details that status needs."""
    s["status"] = 3
    set_byte(s, 16, 3)
    if s["type"] == 0x17:
        s["provider"] = s["deposit_address"] = "x"
        text = lambda k: struct.pack(">H", len(s[k].encode())) + s[k].encode()
        fields = ("provider", "deposit_address", "deposit_memo", "reference", "reason") + (("quoted",) if "quoted" in s else ())
        s["body"] = s["body"][:2 * 49] + b"".join(map(text, fields)).hex()
exec(sys.argv[3])
json.dump(d, open(sys.argv[2], "w"))
PY
  if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/q.json" 2>&1); then
    echo "control FAILED: $1 accepted"; exit 1
  fi
  case "$out" in
    *"$3"*) echo "control: $1 refused" ;;
    *) echo "control FAILED: $1 refused for another reason: $out"; exit 1 ;;
  esac
}
has_label='lambda s: "label=Ana" in s["uri"]'
step_control "label with a line feed" "s = find(0x10, $has_label); s['uri'] = s['uri'].replace('label=Ana', 'label=An%0Aa'); s['labels'] = ['An\\na']" LabelControl
step_control "label with a C1 control" "s = find(0x10, $has_label); s['uri'] = s['uri'].replace('label=Ana', 'label=%C2%85Ana'); s['labels'] = ['\\x85Ana']" LabelControl
step_control "label with a bidi override" "s = find(0x10, $has_label); s['uri'] = s['uri'].replace('label=Ana', 'label=%E2%80%AEAna'); s['labels'] = ['\\u202eAna']" LabelControl
step_control "label of 97 bytes" "s = find(0x10, $has_label); s['uri'] = s['uri'].replace('label=Ana', 'label=' + 'l' * 97); s['labels'] = ['l' * 97]" LabelLength
step_control "message with a line separator" "s = find(0x10); s['uri'] += '&message=a%E2%80%A8b'" LabelControl
step_control "message with a zero-width space" "s = find(0x10); s['uri'] += '&message=a%E2%80%8Bb'" LabelControl
step_control "message with a line feed" "s = find(0x10); s['uri'] += '&message=a%0Ab'" LabelControl
# controls: §6.2 rule 6 — memos that are not text a wallet can show
step_control "memo of arbitrary data" "s = find(0x10); s['uri'] += '&memo=_w'" "MemoForm 0xff"
step_control "memo of a reserved form" "s = find(0x10); s['uri'] += '&memo=9gE'" "MemoForm 0xf6"
step_control "memo that is not UTF-8" "s = find(0x10); s['uri'] += '&memo=ww'" MemoUtf8
step_control "memo with a carriage return" "s = find(0x10); s['uri'] += '&memo=YQ1i'" "MemoControl 0xd"
step_control "memo with a zero-width space" "s = find(0x10); s['uri'] += '&memo=YeKAi2I'" "MemoControl 0x200b"
step_control "payment with no amount" "import re; s = find(0x10, lambda s: 'amount.1=' in s['uri']); s['uri'] = re.sub(r'&amount\\.1=[0-9.]+', '', s['uri'])" AmountMissing
step_control "amounts over max_zat" "find(0x10); case()['inputs']['max_zat'] = 1" AmountOverMax
step_control "amount with nine decimals" "import re; s = find(0x10); s['uri'] = re.sub(r'(amount=[0-9]+\\.[0-9]+)', r'\\g<1>0', s['uri'], count=1)" "ZIP321 amount"
step_control "query to a wallet without queries" "find(0x12, lambda s: not case()['inputs']['caps'] & 256); case()['inputs']['caps'] &= ~4" QueriesUnsupported
step_control "request state 8 on the wire" "set_byte(find(0x13), 32, 8)" UnknownRequestState
step_control "declined state with a txid" "s = find(0x13, lambda s: s['state'] == 1); s['txid'] = 'ab' * 32" TxidWithoutTransaction
step_control "unknown state with a txid" "s = find(0x13, lambda s: s['state'] == 6); s['txid'] = 'ab' * 32" TxidWithoutTransaction
step_control "mined state with no height" "s = find(0x13, lambda s: s['state'] == 4); s['height'] = 0" HeightRule
step_control "broadcast state with no txid on the wire" "s = find(0x13, lambda s: s['state'] == 0); s['body'] = s['body'][:66] + '00' * 32 + s['body'][130:]" StateNeedsTxid
step_control "request answer naming another request" "s = find(0x13); s['request_id'] = 'ee' * 16; s['body'] = s['body'][:32] + 'ee' * 16 + s['body'][64:]" AnswerMismatch
step_control "query about a request this session never sent" "s = find(0x12); s['request_id'] = 'ee' * 16; s['body'] = s['body'][:32] + 'ee' * 16" UnknownRequest
step_control "unknown for a request the wallet received" "s = find(0x13, lambda s: s['state'] == 6); next(x for x in case()['session'] if x['type'] == 0x10 and x.get('delivered') is False)['delivered'] = True" UnknownForReceived
step_control "absent with zatoshi received" "s = find(0x15, lambda s: any(e['state'] == 3 for e in s['entries'])); e = next(e for e in s['entries'] if e['state'] == 3); e['received_zat'] = 1" ReceivedWithoutTx
step_control "unread with zatoshi received" "s = find(0x15, lambda s: any(e['state'] == 4 for e in s['entries'])); e = next(e for e in s['entries'] if e['state'] == 4); e['received_zat'] = 1" ReceivedWithoutTx
step_control "tx state 5 on the wire" "set_byte(find(0x15), 18 + 32, 5)" UnknownTxState
step_control "91 txids in one query" "s = find(0x14, lambda s: len(s['txids']) == 90); s['txids'].append('ee' * 32)" TooManyTxids
step_control "tx answer in another order" "s = find(0x15, lambda s: len(s['entries']) > 1); s['entries'][0], s['entries'][1] = s['entries'][1], s['entries'][0]; b = s['body']; n = 2 * 45; s['body'] = b[:36] + b[36 + n:36 + 2 * n] + b[36:36 + n] + b[36 + 2 * n:]" AnswerMismatch
# controls: what the vectors say of one request holds together, and its payees can be paid
step_control "a second txid for one request" "s = find(0x13, lambda s: s['state'] in (0, 4, 5)); s['txid'] = 'ee' * 32; s['body'] = s['body'][:66] + 'ee' * 32 + s['body'][130:]" SecondTxid
step_control "a mined request answered as declined" "s = find(0x13, lambda s: s['state'] == 4); s['state'] = 1" ContradictsTxid
step_control "an accepted swap in a namespace with no form" "s = find(0x16, lambda s: s['asset'].startswith('aaaaaaaa:')); next(x for x in case()['session'] if x['type'] == 0x17 and x['request_id'] == s['request_id'])['status'] = 0" AcceptedNamespace
step_control "a payee whose Orchard receiver is no Pallas point" "import re; s = find(0x10, lambda s: case()['inputs']['network'] == 0); s['uri'] = re.sub('u1[a-z0-9]+', 'zu1k48e7edzgj2vdurrnjqw8dpv3yht98zq6hvpzhrwsn492e3k0jm94ctx3gvn9sk4znu6qvy7rsk9ddq96493vmacfejvcm3xsgtzdufh', s['uri'], count=1)" OrchardReceiver
"$venv/bin/python" -I - "$root/diff" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import connect_ref as r
T, Z = "ab" * 32, "00" * 32
res = lambda st, t: {"type": 0x11, "request_id": "q", "status": st, "txid": t}
ans = lambda st, t: {"type": 0x13, "request_id": "q", "state": st, "txid": t}
swap = lambda a, st: [{"type": 0x16, "request_id": "s", "asset": a}, {"type": 0x17, "request_id": "s", "status": st, "txid": T if st == 0 else Z}]
def refused(steps, reason):
    try:
        r.check_requests(steps)
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise SystemExit("control FAILED: %s accepted" % reason)
for st in (1, 2, 6):
    refused([res(0, T), ans(st, Z)], "ContradictsTxid")
    refused([ans(3, T), res(st, Z)], "ContradictsTxid")
refused([res(0, T), ans(4, "cd" * 32)], "SecondTxid")
for st in (0, 3):
    refused(swap("aaaaaaaa:R/bbbbbbbb:x", st), "AcceptedNamespace")
r.check_requests([res(0, T), ans(0, T), ans(4, T), ans(5, T)])
r.check_requests([res(3, Z), ans(3, T), ans(4, T)])
r.check_requests([res(1, Z), ans(1, Z)])
r.check_requests(swap("aaaaaaaa:R/bbbbbbbb:x", 2) + swap("eip155:1/erc20:0x1", 0))
print("control: contradicting states, a second txid and an accepted swap with no form refused")
PY
# controls: §6.2 rules 1 and 2, ACCESS §4 — ZIP 316 encodings beside an honest one
"$venv/bin/python" -I - "$root/diff" "$root/core/tests/vectors/ua-revisions.json" <<'PY'
import json, struct, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import connect_ref as r
def refused(f, reason):
    try:
        f()
    except AssertionError as e:
        assert str(e).startswith(reason), "refused for another reason: %s" % e
        return
    raise SystemExit("control FAILED: %s accepted" % reason)
for v, forms in ((3, [b"\x03"]), (0xFD, [b"\xfd\xfd\x00"]), (0x10000, [b"\xfe\x00\x00\x01\x00"]), (0x02000000, [b"\xfe\x00\x00\x00\x02"])):
    for f in forms:
        assert r.compact_size(f, 0) == (v, len(f))
for f in (b"\xfd\x03\x00", b"\xfd\xfc\x00", b"\xfe\x03\x00\x00\x00", b"\xfe\xff\xff\x00\x00", b"\xff\x03" + bytes(7), b"\xff\xff\xff\xff\xff" + bytes(4)):
    refused(lambda: r.compact_size(f, 0), "compactSize not canonical")
refused(lambda: r.compact_size(b"\xfe\x01\x00\x00\x02", 0), "compactSize over")
refused(lambda: r.compact_size(b"\xfd\x03", 0), "compactSize truncated")
ua = {(x["name"], x["network"]): x["address"] for x in json.load(open(sys.argv[2]))["addresses"]}
for net in (0, 1, 2):
    a = ua[("r0 orchard", net)]
    r.payee_rules(a, net); r.payee_rules(a.upper(), net); r.session_address_rules(a, net)
    assert r.request_rules("zcash:%s?amount=1" % a.upper(), net, 3, 0, 10**9)[0][0] == a
    refused(lambda: r.payee_rules(a[:-1] + a[-1].upper() if a[-1].isalpha() else a[0].upper() + a[1:], net), "NotShielded")
    for bad in (a.upper(), " " + a, a + "\n", "\u00a0" + a, a + "\t"):
        refused(lambda: r.session_address_rules(bad, net), "NotShielded")
print("control: non-canonical compactSize, mixed case and whitespace refused; uppercase is the same payee")
PY
# controls: §6.1 max_payments, §6.2.1 request code, §5.3 re-sent offer
has_limit='lambda s: case()["inputs"]["max_payments"] == 3 and len(s["labels"]) == 3'
step_control "3 payments to a wallet that takes 2" "find(0x10, $has_limit); case()['inputs']['max_payments'] = 2" TooManyPayments
step_control "max_payments of 1" "find(0x10, $has_limit); case()['inputs']['max_payments'] = 1" MaxPaymentsRule
step_control "max_payments without multiRecipient" "find(0x10, $has_limit); case()['inputs']['caps'] &= ~1" MaxPaymentsRule
step_control "max_payments cap with no field" "find(0x10, $has_limit); case()['inputs']['max_payments'] = 0" MaxPaymentsField
step_control "max_payments field with no cap" "find(0x10, lambda s: case()['inputs']['max_payments'] == 0 and len(s['labels']) > 1); case()['inputs']['max_payments'] = 5" MaxPaymentsField
step_control "unknown capability bit 9" "find(0x10); case()['inputs']['caps'] |= 512" UnknownCap
# controls: §2.2 return and the return_link of §6.1
handoff='lambda s: case()["outputs"]["handoff_return"]'
step_control "altered handoff return" "find(0x10, $handoff); o = case()['outputs']; o['handoff_return'] = o['handoff_return'][:-1] + ('A' if o['handoff_return'][-1] != 'A' else 'B')" handoff_return
step_control "handoff return with no return_link" "find(0x10, lambda s: case()['inputs']['caps'] & 32 and not case()['inputs']['return_link']); case()['outputs']['handoff_return'] = 'zeconnect1r:' + 'A' * 43" handoff_return
step_control "return_link with an upper-case host" "find(0x10, $handoff); case()['inputs']['return_link'] = 'https://My-app.example/r'" "link_prefix host"
step_control "return_link with a port" "find(0x10, $handoff); case()['inputs']['return_link'] = 'https://my-app.example:443/r'" "link_prefix host"
step_control "return_link with an empty segment" "find(0x10, $handoff); case()['inputs']['return_link'] = 'https://my-app.example/r//x'" "link_prefix path"
step_control "return_link of 257 bytes" "find(0x10, $handoff); case()['inputs']['return_link'] = 'https://my-app.example/' + 'r' * 234" "return_link length"
# controls: SWAP §2 swap payments
step_control "swap request to a wallet without swaps" "find(0x16); case()['inputs']['caps'] &= ~16" SwapsUnsupported
step_control "swap result answering a payment request" "s = find(0x17); s['request_id'] = next(x for x in case()['session'] if x['type'] == 0x10)['request_id']" ResultKind
step_control "payment result answering a swap request" "s = find(0x17); s['type'] = 0x11" ResultKind
step_control "swap details on a declined result" "s = find(0x17, lambda s: s['status'] == 1); s['provider'] = 'x'" SwapDetailsWithoutDeposit
step_control "swap zat past max_zat" "s = find(0x16); s['zat'] = case()['inputs']['max_zat'] + 1" "Amount(swap zat)"
step_control "swap asset with a space" "s = find(0x16); s['asset'] = 'US DC'" "Swap(asset)"
step_control "swap asset named by symbol alone" "s = find(0x16); s['asset'] = 'USDC'" "Swap(asset)"
step_control "swap asset with a token id" "s = find(0x16); s['asset'] = 'eip155:1/erc721:0x06012c8cf97bead5deae237070f9587f8e7a266d/771769'" "Swap(asset)"
step_control "swap asset with a lower-case escape" "s = find(0x16); s['asset'] = 'sui:mainnet/coin:0x2%3a%3asui%3a%3aSUI'" "Swap(asset)"
step_control "swap recipient with a colon" "s = find(0x16); s['recipient'] = 'eip155:1:0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2'" "Swap(recipient)"
step_control "swap asset escaping a byte that stands unescaped" "s = find(0x16); s['asset'] = 'eip155:1/erc20:%41'" "Swap(asset)"
step_control "swap recipient whose escapes are not UTF-8" "s = find(0x16); s['recipient'] = 'alice%FF.near'" "Swap(recipient)"
step_control "broadcast swap result with no provider" "s = find(0x17, lambda s: s['status'] == 0); s['provider'] = ''" "Swap(provider)"
step_control "request code one symbol off" "s = find(0x10); s['code'] = s['code'][:3] + ('A' if s['code'][3] != 'A' else 'B')" RequestCode
step_control "request code of the next request id" "s = find(0x10); rid = bytes.fromhex(s['request_id']); s['request_id'] = (rid[:15] + bytes([rid[15] ^ 1])).hex()" RequestCode
# controls: §6.7 request lifecycle, of a payment request and a swap request
lifecycle="lambda s: case()['inputs']['caps'] & 256"
plain="lambda s: not case()['inputs']['caps'] & 256"
for ty in 0x10 0x16; do
  step_control "expires of 0 on type $ty" "find($ty, $lifecycle)['expires'] = 0" ExpiresZero
  step_control "type $ty with no expires to a wallet with lifecycle" "find($ty, $lifecycle).pop('expires')" ExpiresField
  step_control "type $ty with expires to a wallet without lifecycle" "find($ty, $plain)['expires'] = 1" ExpiresField
  asked="lambda s: any(x['type'] == $ty and x['request_id'] == s['request_id'] and x.get('delivered', True) for x in case()['session'])"
  owed="lambda s: ($asked)(s) and s['outcome'] == 'withdraw' and not s.get('signing')"
  step_control "a withdrawn request of type $ty answered as built" "s = find(0x18, $owed); ss = case()['session']; x = next(x for x in ss[ss.index(s):] if x['type'] in (0x11, 0x17) and x['request_id'] == s['request_id']); in_doubt(x)" WithdrawnStatus
done
# a case with every trace of the capability taken out but one
without="i = case()['inputs']; i['caps'] &= ~256; [s.pop(k, None) for s in case()['session'] for k in ('expires', 'owed', 'quoted')]"
step_control "withdrawal to a wallet without lifecycle" "find(0x18); $without; ss = case()['session']; ss[:] = [s for s in ss if s['type'] != 0x19]" LifecycleUnsupported
step_control "pairing confirmed by a wallet without lifecycle" "find(0x19); $without; ss = case()['session']; ss[:] = [s for s in ss if s['type'] != 0x18]" LifecycleUnsupported
step_control "lifecycle without queries" "find(0x10, $lifecycle); case()['inputs']['caps'] &= ~4" LifecycleNeedsQueries
step_control "withdrawal of a request never sent" "s = find(0x18); s['request_id'] = 'ee' * 16; s['body'] = 'ee' * 16" UnknownRequest
step_control "withdrawal with bytes after the request id" "s = find(0x18); s['body'] += '00'" "withdraw length"
step_control "withdrawal sent by the wallet" "find(0x18)['from'] = 'wallet'" WrongDirection
step_control "withdrawal of an unseen request recorded as handed to the host" "s = find(0x18, lambda s: s.get('outcome') == 'ignored'); s['outcome'] = 'withdraw'" WithdrawOutcome
step_control "pairing confirmed with a body" "find(0x19)['body'] = '00'" "confirmed length"
step_control "pairing confirmed by the app" "find(0x19)['from'] = 'app'" WrongDirection
step_control "a payment asked for before the pairing is confirmed" "find(0x19, lambda s: case()['outputs']['handoff_return'] is None)['delivered'] = False" NotConfirmed
step_control "waiting from a wallet without lifecycle" "s = find(0x13, lambda s: not case()['inputs']['caps'] & 256 and s['state'] in (1, 2, 6)); s['state'] = 7; s['body'] = s['body'][:64] + '07' + s['body'][66:]" WaitingWithoutLifecycle
step_control "waiting for a request already answered" "s = find(0x13, lambda s: case()['inputs']['caps'] & 256 and s['state'] in (1, 2)); s['state'] = 7; s['body'] = s['body'][:64] + '07' + s['body'][66:]" WaitingNotPending
step_control "swap details for a payment request" "s = find(0x13, lambda s: case()['inputs']['caps'] & 256 and not s['provider']); s['provider'] = s['deposit_address'] = 'x'" DetailsWithoutDeposit
step_control "owed with a leading zero" "find(0x16, $lifecycle)['owed'] = '00.1'" "Swap(owed)"
step_control "quoted of zero" "find(0x17, lambda s: case()['inputs']['caps'] & 256 and s['status'] == 0)['quoted'] = '0.0'" "Swap(quoted)"
step_control "quoted on a swap not built" "find(0x17, lambda s: case()['inputs']['caps'] & 256 and s['status'] == 2)['quoted'] = '1'" SwapDetailsWithoutDeposit
# controls: §6.1 network — a regtest request checked as test, and network 3
step_control "regtest payee to a test wallet" "find(0x10, lambda s: case()['inputs']['network'] == 2); case()['inputs']['network'] = 1" WrongNetwork
step_control "test payee to a regtest wallet" "find(0x10, lambda s: case()['inputs']['network'] == 1); case()['inputs']['network'] = 2" WrongNetwork
step_control "network value 3" "find(0x10, lambda s: case()['inputs']['network'] == 2); case()['inputs']['network'] = 3" UnknownNetwork
step_control "re-sent offer with a new key" "s = find(0x30, lambda s: s.get('delivered') is False); nxt = case()['session'][case()['session'].index(s) + 1]; nxt['seed'] = 'ee' * 32" ResendNewKey
# controls: §5.3 accept copy — a fresh ciphertext, and a copy with no re-sent offer before it
step_control "accept copy with a new ciphertext" "s = find(0x31, lambda s: s.get('copy')); s['eseed'] = 'ee' * 64" AcceptCopyChanged
step_control "accept copy with no re-sent offer" "s = find(0x31, lambda s: s.get('copy')); ss = case()['session']; del ss[ss.index(s) - 1]" CopyWithoutReSentOffer
step_control "accept copy of an accept that arrived" "s = find(0x31, lambda s: s.get('copy')); ss = case()['session']; i = ss.index(s); ss[i - 2]['delivered'] = True; del ss[i - 1]" CopyWithoutLostAccept
# control: §6.3 txid order — the explorer hex in digest order must be refused
python3 - "$root/core/tests/vectors/txid-order.json" "$tmp/order.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1])); v["explorer_hex"] = v["digest_order_hex"]
json.dump(v, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/v.json" "$root/core/tests/vectors/xwing-draft06.json" "$tmp/order.json" 2>&1); then
  echo "control FAILED: txid in digest order accepted"; exit 1
fi
case "$out" in
  *TxidOrder*) echo "control: txid in digest order refused" ;;
  *) echo "control FAILED: txid order refused for another reason: $out"; exit 1 ;;
esac
# control: §6.1, §6.2 rules 1, 2 — a revision 2 address recorded with another outcome must be refused
python3 - "$root/core/tests/vectors/ua-revisions.json" "$tmp/ua.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
a = next(a for a in v["addresses"] if a["address"].startswith("zuregtest1") and a["outcome"] == "orchard")
a["outcome"] = "NotShielded"
json.dump(v, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/connect_ref.py" "$tmp/v.json" "$root/core/tests/vectors/xwing-draft06.json" \
  "$root/core/tests/vectors/txid-order.json" "$tmp/ua.json" 2>&1); then
  echo "control FAILED: revision 2 address with a changed outcome accepted"; exit 1
fi
case "$out" in
  *"UA vector"*) echo "control: revision 2 address with a changed outcome refused" ;;
  *) echo "control FAILED: UA vector refused for another reason: $out"; exit 1 ;;
esac
# Access modules (docs/ACCESS.md): bodies, mutated bodies, §4 addresses and
# sign-in keys, signatures and parts, against diff/access_ref.py; ZIP 32's
# own Registered KD vectors
(cd "$root/core" && cargo run -q --example gen_access_vectors -- "$n") > "$tmp/access.json"
z32="$root/core/tests/vectors/zip32-registered.json"
"$venv/bin/python" -I "$root/diff/access_ref.py" "$tmp/access.json" "$z32"
"$venv/bin/python" -I "$root/diff/test_access_ref.py"
access_control() { # name python-edit expected-message [vectors-file-to-edit]
  local src="${4:-$tmp/access.json}" out
  python3 - "$src" "$tmp/access-bad.json" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def flip(h, at=-1):
    b = bytearray.fromhex(h); b[at] ^= 1; return b.hex()
exec(sys.argv[3])
json.dump(d, open(sys.argv[2], "w"))
PY
  if [ -n "${4:-}" ]; then
    out=$("$venv/bin/python" -I "$root/diff/access_ref.py" "$tmp/access.json" "$tmp/access-bad.json" 2>&1) && { echo "control FAILED: $1 accepted"; exit 1; }
  else
    out=$("$venv/bin/python" -I "$root/diff/access_ref.py" "$tmp/access-bad.json" "$z32" 2>&1) && { echo "control FAILED: $1 accepted"; exit 1; }
  fi
  case "$out" in
    *"$3"*) echo "control: $1 refused" ;;
    *) echo "control FAILED: $1 refused for another reason: $out"; exit 1 ;;
  esac
}
access_control "a sign-in seed one bit off" 'd["sign_in"][0]["xi"] = flip(d["sign_in"][0]["xi"])' "ZIP 32 sign-in seed differs"
access_control "a signature one bit off" 'd["sign_in"][1]["signature"] = flip(d["sign_in"][1]["signature"])' "signature differs"
access_control "a public key one bit off" 'd["sign_in"][2]["public_key"] = flip(d["sign_in"][2]["public_key"], 0)' "public key differs"
access_control "a sign-in under another origin" 's = d["sign_in"][0]; s["origin"] = "https://other.example"' "ZIP 32 sign-in seed differs"
access_control "a body one bit off" 'b = next(b for b in d["bodies"] if b["type"] == 0x47); b["body"] = flip(b["body"], 20)' "built bytes differ"
access_control "a refused mutation recorded as accepted" 'm = next(m for m in d["mutations"] if m["verdict"].startswith("Access")); m["verdict"] = "ok"' "disagreements"
access_control "an accepted mutation recorded as refused" 'm = next(m for m in d["mutations"] if m["verdict"] == "ok"); m["verdict"] = "Malformed"' "disagreements"
access_control "a transparent address recorded as ok" 'a = next(a for a in d["addresses"] if a["verdict"] == "NotShielded"); a["verdict"] = "ok"' "in the core"
access_control "a wrong-network address recorded as not shielded" 'a = next(a for a in d["addresses"] if a["verdict"] == "WrongNetwork"); a["verdict"] = "NotShielded"' "in the core"
access_control "a statement ending 86701 s ahead recorded as signed" 't = next(t for t in d["sign_times"] if t["expires"] - t["now"] == 86701); t["verdict"] = "ok"' "in the core"
access_control "a part past the answer's length recorded as kept" 's = next(s for r in d["part_runs"] if r["what"] == "parts without end" for s in r["steps"] if "length" in s["verdict"]); s["verdict"] = "pending"' "AnswerLength here, pending in the core"
access_control "a part of an algorithm not offered recorded as kept" 's = next(s for r in d["part_runs"] if r["what"] == "an algorithm not accepted" for s in r["steps"]); s["verdict"] = "pending"' "AlgNotAccepted here, pending in the core"
access_control "a ZIP 32 vector one bit off" 'd["vectors"][1]["sk"] = flip(d["vectors"][1]["sk"])' "ZIP 32 registered vector differs" "$z32"
# Session state machine (§5): random runs of both sides, with frames out of
# order, repeated, altered, misdirected and lost, against diff/session_ref.py
(cd "$root/core" && cargo run -q --example gen_session --features fuzzing -- "$n") > "$tmp/sess.json"
"$venv/bin/python" -I "$root/diff/session_ref.py" "$tmp/sess.json"
# control: a delivery the core refused, recorded as accepted
python3 - "$tmp/sess.json" "$tmp/sess-bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
r, k = next((r, k) for r in d["runs"] for k, s in enumerate(r["steps"]) if s.get("outcome") == "Crypto")
r["steps"][k]["outcome"] = "request"
d["runs"] = [r]
json.dump(d, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/session_ref.py" "$tmp/sess-bad.json" 2>&1); then
  echo "control FAILED: a changed session outcome was accepted"; exit 1
fi
case "$out" in
  *"Crypto here, request in the core"*) echo "control: changed session outcome refused" ;;
  *) echo "control FAILED: session run refused for another reason: $out"; exit 1 ;;
esac
# control: §5.4 — the session deleted at once, with a frame of the current epoch unread
python3 - "$tmp/sess.json" "$tmp/sess-bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
def early(r):
    """The run with its end moved to just behind the Revoke, if a result came between."""
    ss = r["steps"]
    for k, s in enumerate(ss):
        if s.get("outcome") == "ending":
            end = next((j for j in range(k, len(ss)) if ss[j]["op"] == "end" and ss[j]["side"] == s["side"]), None)
            if end and any(x.get("outcome") == "result" and x["side"] == s["side"] for x in ss[k:end]):
                return ss[:k + 1] + [ss[end]]
r = next(r for r in d["runs"] if early(r))
r["steps"] = early(r)
d["runs"] = [r]
json.dump(d, open(sys.argv[2], "w"))
PY
if out=$("$venv/bin/python" -I "$root/diff/session_ref.py" "$tmp/sess-bad.json" 2>&1); then
  echo "control FAILED: a session deleted with a result unread was accepted"; exit 1
fi
case "$out" in
  *EndedEarly*) echo "control: session deleted with a result unread refused" ;;
  *) echo "control FAILED: early end refused for another reason: $out"; exit 1 ;;
esac
# ZIP 321 (§6.2): mutated request URIs, decided by diff/connect_ref.py's own
# grammar and by the core's check_request, must get the same verdict and error
"$venv/bin/python" -I "$root/diff/uri_fuzz.py" make "$root/core/tests/vectors/connect-v1.json" "$tmp/uris.jsonl" $((n * 200))
(cd "$root/core" && cargo run -q --example check_uris) < "$tmp/uris.jsonl" > "$tmp/uris-rust.txt"
"$venv/bin/python" -I "$root/diff/uri_fuzz.py" check "$tmp/uris.jsonl" "$tmp/uris-rust.txt"
# control: a URI the core refused, recorded as accepted
python3 - "$tmp/uris.jsonl" "$tmp/uris-rust.txt" "$tmp/uris-bad.txt" <<'PY'
import sys
v = open(sys.argv[2]).read().split("\n")
k = next(k for k, x in enumerate(v) if x.startswith("Malformed"))
v[k] = "ok"
open(sys.argv[3], "w").write("\n".join(v))
PY
if out=$("$venv/bin/python" -I "$root/diff/uri_fuzz.py" check "$tmp/uris.jsonl" "$tmp/uris-bad.txt" 2>&1); then
  echo "control FAILED: a changed URI verdict was accepted"; exit 1
fi
case "$out" in
  *"disagreements 1"*) echo "control: changed URI verdict refused" ;;
  *) echo "control FAILED: URI check failed for another reason: $out"; exit 1 ;;
esac
# control: a refusal recorded with another error
python3 - "$tmp/uris-rust.txt" "$tmp/uris-bad.txt" <<'PY'
import sys
v = open(sys.argv[1]).read().split("\n")
v[v.index("NotShielded")] = "WrongNetwork"
open(sys.argv[2], "w").write("\n".join(v))
PY
if out=$("$venv/bin/python" -I "$root/diff/uri_fuzz.py" check "$tmp/uris.jsonl" "$tmp/uris-bad.txt" 2>&1); then
  echo "control FAILED: a changed URI error was accepted"; exit 1
fi
case "$out" in
  *"disagreements 1"*) echo "control: changed URI error refused" ;;
  *) echo "control FAILED: URI check failed for another reason: $out"; exit 1 ;;
esac
# Request bodies (§6.2, §6.7, SWAP §2): generated and broken bodies of 0x10,
# 0x13 and 0x16..=0x19, decided by both sides as their receiver would; the
# fields read from an accepted one, each payment's label, message and memo
# among them, are the same
"$venv/bin/python" -I "$root/diff/request_fuzz.py" make "$tmp/requests.jsonl" $((n * 50))
(cd "$root/core" && cargo run -q --example check_requests --features fuzzing) < "$tmp/requests.jsonl" > "$tmp/requests-rust.txt"
"$venv/bin/python" -I "$root/diff/request_fuzz.py" check "$tmp/requests.jsonl" "$tmp/requests-rust.txt"
request_control() { # name python-edit-of-v
  python3 - "$tmp/requests-rust.txt" "$tmp/requests-bad.txt" "$2" <<'PY'
import json, sys
v = open(sys.argv[1]).read().split("\n")
def edit(pred, f):
    k = next(k for k, x in enumerate(v) if x.startswith("ok ") and pred(json.loads(x[3:])))
    d = json.loads(v[k][3:]); f(d); v[k] = "ok " + json.dumps(d)
exec(sys.argv[3])
open(sys.argv[2], "w").write("\n".join(v))
PY
  if out=$("$venv/bin/python" -I "$root/diff/request_fuzz.py" check "$tmp/requests.jsonl" "$tmp/requests-bad.txt" 2>&1); then
    echo "control FAILED: $1 accepted"; exit 1
  fi
  case "$out" in
    *"disagreements 1"*) echo "control: $1 refused" ;;
    *) echo "control FAILED: $1 refused for another reason: $out"; exit 1 ;;
  esac
}
request_control "an expires one second off" 'edit(lambda d: d.get("expires"), lambda d: d.update(expires=d["expires"] - 1))'
request_control "an owed not reported" 'edit(lambda d: d.get("owed"), lambda d: d.update(owed=None))'
request_control "a memo not reported" 'edit(lambda d: d.get("payments") and d["payments"][0]["memo"], lambda d: d["payments"][0].update(memo=None))'
request_control "a transparent payee not marked" 'edit(lambda d: d.get("payments") and d["payments"][0]["public"], lambda d: d["payments"][0].update(public=False))'
request_control "a refused body recorded as accepted" 'v[next(k for k, x in enumerate(v) if not x.startswith("ok "))] = "ok {}"'
