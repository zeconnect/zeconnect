#!/usr/bin/env bash
# Runs the ProVerif model and two controls; exits non-zero on any unexpected result.
#   connect.pv          every query true except the six reachability controls
#   offer channel public  secrecy and authentication fail
#   wallet ephemeral leaked after the session  pre-rekey secrets fail, the rekeyed secret holds
#   accept copy with a fresh ciphertext  the rekeyed roots no longer agree
#   wallet state leaked after the switch  what §5.3 keeps (new root, the old
#       epoch's receive chain past the frames read, the request code key):
#       old-epoch traffic stays secret; the rekeyed secret and the code do not
#   wallet state leaked with the old root  old-epoch traffic is exposed
#   offer channel public, code without pkA and pkE  equal codes no longer mean
#       one root: the code must bind the keys, not only the nonces
set -u
cd "$(dirname "$0")"
PV=${PROVERIF:-proverif}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0

sed 's/^free oob: channel \[private\]\./free oob: channel./' connect.pv > "$tmp/offer_public.pv"
sed 's/out(c, psk)(\*LEAK_SKE\*)\./out(c, (psk, skE))./' connect.pv > "$tmp/leak_ske.pv"
sed 's/^\(  out(c, aenc(kdf2(kdf1(kdf1(kdf1(ckAW, l_msg), l_msg), l_msg), l_msg), t_rekey_accept, \)kemct(pkR, rR)));$/  new rR2: bitstring;\
\1kemct(pkR, rR2)));/' connect.pv > "$tmp/fresh_copy.pv"
sed 's/out(c, psk)(\*LEAK_SKE\*)\./out(c, (psk, root2, kdf1(kdf1(kdf1(ckAW, l_msg), l_msg), l_msg), kdf2(ck2, l_split)))./' connect.pv > "$tmp/leak_state.pv"
sed 's/out(c, psk)(\*LEAK_SKE\*)\./out(c, (psk, root2, kdf1(kdf1(kdf1(ckAW, l_msg), l_msg), l_msg), kdf2(ck2, l_split), root))./' connect.pv > "$tmp/leak_old_root.pv"
sed -e 's/^free oob: channel \[private\]\./free oob: channel./' \
  -e 's/H((l_sas, pk(skA), pkE, nA, nW))/H((l_sas, nA, nW))/' \
  -e 's/H((l_sas, pkA, pk(skE), nA, nW))/H((l_sas, nA, nW))/' connect.pv > "$tmp/code_no_keys.pv"
[ "$(grep -c 'H((l_sas, nA, nW))' "$tmp/code_no_keys.pv")" = 2 ] || { echo "control code_no_keys.pv: edit did not apply"; fail=1; }
for f in "$tmp/offer_public.pv" "$tmp/leak_ske.pv" "$tmp/fresh_copy.pv" "$tmp/leak_state.pv" "$tmp/leak_old_root.pv"; do
  cmp -s connect.pv "$f" && { echo "control $(basename "$f"): edit did not apply"; fail=1; }
done

nmain=0
expect() { # file query-substring expected(true|false)
  local got
  [ "$1" = connect.pv ] && nmain=$((nmain + 1))
  got=$(grep -F "RESULT" "$1.out" | grep -F -- "$2" | head -1 | sed -E 's/.* is (true|false)\.$/\1/')
  if [ "$got" = "$3" ]; then echo "ok   $(basename "$1") :: $2 = $3"
  else echo "FAIL $(basename "$1") :: $2 expected $3 got '${got:-missing}'"; fail=1; fi
}

for f in connect.pv "$tmp/offer_public.pv" "$tmp/leak_ske.pv" "$tmp/fresh_copy.pv" "$tmp/leak_state.pv" "$tmp/leak_old_root.pv" "$tmp/code_no_keys.pv"; do
  "$PV" "$f" > "$f.out" 2>&1 || { echo "proverif failed on $f"; tail -5 "$f.out"; fail=1; }
done

M=connect.pv
expect $M "attacker_p1(secret_req[])" true
expect $M "attacker_p1(secret_res[])" true
expect $M "attacker_p1(secret_rk[])" true
expect $M "attacker_p1(secret_ans[])" true
expect $M "attacker_p1(secret_code[])" true
expect $M "inj-event(WAccepted(o,r)) ==> inj-event(AAccepted(o,r))" true
expect $M "event(AAccepted(o,r)) ==> event(AOfferSent(o))" true
expect $M "inj-event(AGotMsg1(o,r)) ==> inj-event(WSentMsg1(o,r))" true
expect $M "inj-event(WGotReq(r,m)) ==> inj-event(ASentReq(r,m))" true
expect $M "inj-event(AGotRes(r,m)) ==> inj-event(WSentRes(r,m))" true
expect $M "inj-event(WGotQuery(r,q,x)) ==> inj-event(ASentQuery(r,q,x))" true
expect $M "inj-event(AGotAns(r,q,a)) ==> inj-event(WSentAns(r,q,a))" true
expect $M "event(WRekeyed(r,r2_1)) ==> event(ARekeyed(r,r2_1))" true
expect $M "event(WCode(r,x,k)) ==> event(ACode(r,x,k))" true
expect $M "event(AShows(o,r,s)) && event(WShows(o2,r2_1,s)) ==> r = r2_1" true
expect $M "not event(WShows(o,r,s))" false
expect $M "not event(AGotRes(r,m))" false
expect $M "not event(AGotAns(r,q,a))" false
expect $M "not event(WRekeyed(r,r2_1))" false
expect $M "not event(WCode(r,x,k))" false
expect $M "not event(AReadCopy(false))" false
expect $M "not event(WReadCopy(false))" false

# every query of the model has an expectation above
nq=$(grep -c "^RESULT" connect.pv.out || true)
if [ "$nq" -ne "$nmain" ]; then echo "FAIL connect.pv: $nq queries, $nmain expected results"; fail=1
else echo "ok   connect.pv: all $nq queries checked"; fi

O="$tmp/offer_public.pv"
expect "$O" "attacker_p1(secret_req[])" false
expect "$O" "inj-event(WAccepted(o,r)) ==> inj-event(AAccepted(o,r))" false
expect "$O" "inj-event(AGotMsg1(o,r)) ==> inj-event(WSentMsg1(o,r))" false
expect "$O" "attacker_p1(secret_ans[])" false
expect "$O" "inj-event(AGotAns(r,q,a)) ==> inj-event(WSentAns(r,q,a))" false
expect "$O" "attacker_p1(secret_code[])" false
# a seen offer: equal codes still mean one root (§4.5)
expect "$O" "event(AShows(o,r,s)) && event(WShows(o2,r2_1,s)) ==> r = r2_1" true
expect "$O" "not event(WShows(o,r,s))" false

K="$tmp/code_no_keys.pv"
expect "$K" "event(AShows(o,r,s)) && event(WShows(o2,r2_1,s)) ==> r = r2_1" false

L="$tmp/leak_ske.pv"
expect "$L" "attacker_p1(secret_req[])" false
expect "$L" "attacker_p1(secret_ans[])" false
expect "$L" "attacker_p1(secret_code[])" false
expect "$L" "attacker_p1(secret_rk[])" true

F="$tmp/fresh_copy.pv"
expect "$F" "event(WRekeyed(r,r2_1)) ==> event(ARekeyed(r,r2_1))" false
expect "$F" "not event(WReadCopy(false))" false

S="$tmp/leak_state.pv"
expect "$S" "attacker_p1(secret_req[])" true
expect "$S" "attacker_p1(secret_res[])" true
expect "$S" "attacker_p1(secret_ans[])" true
expect "$S" "attacker_p1(secret_rk[])" false
expect "$S" "attacker_p1(secret_code[])" false

R="$tmp/leak_old_root.pv"
expect "$R" "attacker_p1(secret_req[])" false
expect "$R" "attacker_p1(secret_res[])" false
expect "$R" "attacker_p1(secret_ans[])" false

# handoff.pv (§2.2) and four controls:
#   offer channel public        A confirms a session W never approved
#   return value without sas    likewise: ret must be bound to the session
#   return not checked          A takes a wake, or any return, as approval
#   wake link from outside m0   W wakes a link another app named
cp handoff.pv "$tmp/handoff.pv"
sed 's/^free toW: channel \[private\]\./free toW: channel./' handoff.pv > "$tmp/handoff_offer_public.pv"
sed -e 's/H((l_ret, H((l_sas, pk(skA), pkE, nA, nW))))(\*RET_A\*)/H(l_ret)/' \
  -e 's/H((l_ret, H((l_sas, pkA, pk(skE), nA, nW))))(\*RET_W\*)/H(l_ret)/' handoff.pv > "$tmp/handoff_ret_unbound.pv"
[ "$(grep -c 'H(l_ret)' "$tmp/handoff_ret_unbound.pv")" = 2 ] || { echo "control handoff_ret_unbound.pv: edit did not apply"; fail=1; }
sed 's/^  if ret = H((l_ret, H((l_sas, pk(skA), pkE, nA, nW))))(\*RET_A\*) then$/  if true then/' handoff.pv > "$tmp/handoff_no_ret_check.pv"
sed 's/^  let wl: bitstring = link0(\*WAKE_LINK\*) in$/  in(c, wl: bitstring);/' handoff.pv > "$tmp/handoff_wake_public.pv"
for f in "$tmp/handoff_offer_public.pv" "$tmp/handoff_no_ret_check.pv" "$tmp/handoff_wake_public.pv"; do
  cmp -s handoff.pv "$f" && { echo "control $(basename "$f"): edit did not apply"; fail=1; }
done
for f in "$tmp/handoff.pv" "$tmp/handoff_offer_public.pv" "$tmp/handoff_ret_unbound.pv" "$tmp/handoff_no_ret_check.pv" "$tmp/handoff_wake_public.pv"; do
  "$PV" "$f" > "$f.out" 2>&1 || { echo "proverif failed on $f"; tail -5 "$f.out"; fail=1; }
done
D="$tmp/handoff.pv"
expect "$D" "inj-event(AConfirmed(o_2,r)) ==> inj-event(WApproved(o_2,r,hostA))" true
expect "$D" "not attacker(secret_req[])" true
expect "$D" "event(WGotReq(r,m)) && event(AConfirmed(o_2,r)) ==> event(ASentReq(r,m))" true
expect "$D" "event(WApproved(o_2,r,hostA)) ==> event(AAccepted(o_2,r))" false
expect "$D" "not event(AConfirmed(o_2,r))" false
expect "$D" "event(WWakeA(o_2,h)) && event(AOfferSent(o_2)) ==> h = hostA" true
expect "$D" "event(AWoken(o_2)) ==> event(WWakeA(o_2,hostA))" false
expect "$D" "not event(WWoken(o_2))" false
[ "$(grep -c '^RESULT' "$D.out")" = 8 ] || { echo "FAIL handoff.pv: query count changed"; fail=1; }
expect "$tmp/handoff_offer_public.pv" "inj-event(AConfirmed(o_2,r)) ==> inj-event(WApproved(o_2,r,hostA))" false
expect "$tmp/handoff_ret_unbound.pv" "inj-event(AConfirmed(o_2,r)) ==> inj-event(WApproved(o_2,r,hostA))" false
expect "$tmp/handoff_no_ret_check.pv" "inj-event(AConfirmed(o_2,r)) ==> inj-event(WApproved(o_2,r,hostA))" false
expect "$tmp/handoff_wake_public.pv" "event(WWakeA(o_2,h)) && event(AOfferSent(o_2)) ==> h = hostA" false
# the wake link needs no check of its own for the approval: W still shows the
# AppHello's host, so A's confirmation keeps its guarantee
expect "$tmp/handoff_wake_public.pv" "inj-event(AConfirmed(o_2,r)) ==> inj-event(WApproved(o_2,r,hostA))" true

# ohttp.pv (§3.1) and three controls:
#   offer channel public        keys_hash no longer pins the gateway: secrecy fails
#   keys_hash not checked       the client seals to any key: secrecy fails
#   response key without ss     anyone can answer: response authentication fails
cp ohttp.pv "$tmp/ohttp.pv"
sed 's/^free oob: channel \[private\]\./free oob: channel./' ohttp.pv > "$tmp/ohttp_offer_public.pv"
sed 's/if H((l_keys, keys)) = kh(\*CHECK\*) then/if true then/' ohttp.pv > "$tmp/ohttp_no_check.pv"
sed 's/kdf1(kdf2(ss, l_res), (enc, rn))/kdf1(l_res, (enc, rn))/g' ohttp.pv > "$tmp/ohttp_res_unbound.pv"
for f in "$tmp/ohttp_offer_public.pv" "$tmp/ohttp_no_check.pv" "$tmp/ohttp_res_unbound.pv"; do
  cmp -s ohttp.pv "$f" && { echo "control $(basename "$f"): edit did not apply"; fail=1; }
done
for f in "$tmp/ohttp.pv" "$tmp/ohttp_offer_public.pv" "$tmp/ohttp_no_check.pv" "$tmp/ohttp_res_unbound.pv"; do
  "$PV" "$f" > "$f.out" 2>&1 || { echo "proverif failed on $f"; tail -5 "$f.out"; fail=1; }
done
O="$tmp/ohttp.pv"
expect "$O" "not attacker(secret_req[])" true
expect "$O" "not attacker(answer(secret_req[]))" true
expect "$O" "inj-event(CAccepted(n_2)) ==> inj-event(GAnswered(n_2))" true
expect "$O" "event(GGot(n_2)) ==> event(CSent(n_2))" false
expect "$O" "not event(CAccepted(n_2))" false
expect "$tmp/ohttp_offer_public.pv" "not attacker(secret_req[])" false
expect "$tmp/ohttp_no_check.pv" "not attacker(secret_req[])" false
expect "$tmp/ohttp_res_unbound.pv" "inj-event(CAccepted(n_2)) ==> inj-event(GAnswered(n_2))" false

rm -f connect.pv.out
[ $fail -eq 0 ] && echo "model: all expectations met" || echo "model: FAILED"
exit $fail
