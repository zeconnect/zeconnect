#!/usr/bin/env bash
# Runs the ProVerif models and their controls; exits non-zero on any unexpected result.
#   connect.pv          every query true except the reachability controls
#   offer channel public  secrecy and authentication fail (rekey cut, below)
#   wallet ephemeral leaked after the session  pre-rekey secrets fail, the rekeyed secrets hold
#   accept copy with a fresh ciphertext (A's, W's)  the rekeyed roots no longer agree
#   wallet state leaked after the switch  what §5.3 keeps (new root, the old
#       epoch's receive chain past the frames read, the request code key):
#       old-epoch traffic stays secret; the rekeyed secrets and the code do not
#   wallet state leaked with the old root  old-epoch traffic is exposed
#   offer channel public, code without pkA and pkE  equal codes no longer mean
#       one root: the code must bind the keys, not only the nonces (rekey cut)
#   no tie rule (W takes A's offer with its own outstanding)  crossing
#       offers leave the two sides on different roots
#   Revoke sealed on the new epoch  a W that has not switched never opens it
#   hellos read outside the sealed payloads  neither side's view of the
#       peer's hello is authenticated
# The connect.pv runs go in parallel, PROVERIF_JOBS at a time (default 4).
set -u
cd "$(dirname "$0")"
PV=${PROVERIF:-proverif}
JOBS=${PROVERIF_JOBS:-4}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0

# the two public-offer controls check the handshake and the first epoch; they
# stop each side before the rekey, which a public offer makes too costly to saturate
norekey=(-e 's/if true(\*REKEY_A\*) then/if false then/' -e 's/if true(\*REKEY_W\*) then/if false then/')
sed -e 's/^free oob: channel \[private\]\./free oob: channel./' "${norekey[@]}" connect.pv > "$tmp/offer_public.pv"
[ "$(grep -c '^  if false then$' "$tmp/offer_public.pv")" = 2 ] || { echo "control offer_public.pv: edit did not apply"; fail=1; }
sed 's/out(c, psk)(\*LEAK_SKE\*)/out(c, (psk, skE))/' connect.pv > "$tmp/leak_ske.pv"
sed 's/^\(.*\)kemct(pkR, rR)))(\*COPY_A\*);$/    new rR2: bitstring;\1kemct(pkR, rR2)));/' connect.pv > "$tmp/fresh_copy.pv"
sed 's/^\(.*\)kemct(pkO, rW)))(\*COPY_W\*);$/    new rW2: bitstring;\1kemct(pkO, rW2)));/' connect.pv > "$tmp/fresh_copy_w.pv"
sed 's/out(c, psk)(\*LEAK_SKE\*)/out(c, (psk, root2, nx(nx(nx(ckAW))), kdf2(ck2, l_split)))/' connect.pv > "$tmp/leak_state.pv"
sed 's/out(c, psk)(\*LEAK_SKE\*)/out(c, (psk, root2, nx(nx(nx(ckAW))), kdf2(ck2, l_split), root))/' connect.pv > "$tmp/leak_old_root.pv"
sed -e 's/^free oob: channel \[private\]\./free oob: channel./' "${norekey[@]}" \
  -e 's/H((l_sas, pk(skA), pkE, nA, nW))/H((l_sas, nA, nW))/' \
  -e 's/H((l_sas, pkA, pk(skE), nA, nW))/H((l_sas, nA, nW))/' connect.pv > "$tmp/code_no_keys.pv"
[ "$(grep -c 'H((l_sas, nA, nW))' "$tmp/code_no_keys.pv")" = 2 ] || { echo "control code_no_keys.pv: edit did not apply"; fail=1; }
[ "$(grep -c '^  if false then$' "$tmp/code_no_keys.pv")" = 2 ] || { echo "control code_no_keys.pv: rekey cut did not apply"; fail=1; }
sed 's/if woff = false(\*TIE\*) then/if true then/' connect.pv > "$tmp/no_tie.pv"
sed 's/pick(aoff, mk(cAW7), mk(cAW5))(\*REVOKE_KEY\*)/mk(kdf1(root2, l_epoch))/' connect.pv > "$tmp/revoke_new.pv"
sed -e 's/^  let (hcaps: bitstring, hret: bool) = wh in(\*WH_A\*)$/  in(c, (hcaps: bitstring, hret: bool));/' \
  -e 's/^  let (gz: bitstring, gl: bitstring) = ah in(\*AH_W\*)$/  in(c, (gz: bitstring, gl: bitstring));/' connect.pv > "$tmp/hello_clear.pv"
[ "$(grep -cE '^  in\(c, \((hcaps|gz): bitstring' "$tmp/hello_clear.pv")" = 2 ] || { echo "control hello_clear.pv: edit did not apply"; fail=1; }
for f in "$tmp/offer_public.pv" "$tmp/leak_ske.pv" "$tmp/fresh_copy.pv" "$tmp/fresh_copy_w.pv" "$tmp/leak_state.pv" \
  "$tmp/leak_old_root.pv" "$tmp/no_tie.pv" "$tmp/revoke_new.pv"; do
  cmp -s connect.pv "$f" && { echo "control $(basename "$f"): edit did not apply"; fail=1; }
done

# keep REGEX FILE: drops from FILE every query declaration whose text does not
# match REGEX, so that a control proves only what it is checked for
keep() {
  awk -v keep="$1" '/^query / { inq = 1; q = "" }
    inq { q = q $0 "\n"; if ($0 ~ /\.$/) { inq = 0; if (q ~ keep) printf "%s", q }; next }
    { print }' "$2" > "$2.k" && mv "$2.k" "$2"
}
keep 'secret_req|secret_ans|secret_code|WAccepted|AGotMsg1|AGotAns|WShows' "$tmp/offer_public.pv"
keep 'AShows' "$tmp/code_no_keys.pv"
keep 'attacker' "$tmp/leak_ske.pv"
keep 'attacker' "$tmp/leak_state.pv"
keep 'attacker' "$tmp/leak_old_root.pv"
keep 'ARekeyed|WReadCopy' "$tmp/fresh_copy.pv"
keep 'WAccRekeyed|AReadAcc' "$tmp/fresh_copy_w.pv"
keep 'WRoot2' "$tmp/no_tie.pv"
keep 'WGotRevoke' "$tmp/revoke_new.pv"
keep 'Hello' "$tmp/hello_clear.pv"

nmain=0
expect() { # file query-substring expected(true|false)
  local got
  [ "$1" = connect.pv ] && nmain=$((nmain + 1))
  got=$(grep -F "RESULT" "$1.out" | grep -F -- "$2" | head -1 | sed -E 's/.* is (true|false)\.$/\1/')
  if [ "$got" = "$3" ]; then echo "ok   $(basename "$1") :: $2 = $3"
  else echo "FAIL $(basename "$1") :: $2 expected $3 got '${got:-missing}'"; fail=1; fi
}

# runs proverif on every file named, JOBS at a time; a failed run is reported
pv_all() {
  local f
  for f in "$@"; do printf '%s\n' "$f"; done |
    xargs -P "$JOBS" -I{} sh -c '"$0" "$1" > "$1.out" 2>&1 || echo "proverif failed on $1"' "$PV" {} > "$tmp/pv_errors" ||
    { echo "proverif runs did not all complete"; fail=1; }
  if [ -s "$tmp/pv_errors" ]; then
    cat "$tmp/pv_errors"
    for f in $(sed 's/^proverif failed on //' "$tmp/pv_errors"); do tail -5 "$f.out"; done
    fail=1
  fi
}

pv_all connect.pv "$tmp/offer_public.pv" "$tmp/leak_ske.pv" "$tmp/fresh_copy.pv" "$tmp/fresh_copy_w.pv" \
  "$tmp/leak_state.pv" "$tmp/leak_old_root.pv" "$tmp/code_no_keys.pv" "$tmp/no_tie.pv" "$tmp/revoke_new.pv" \
  "$tmp/hello_clear.pv"

M=connect.pv
expect $M "attacker_p1(secret_req[])" true
expect $M "attacker_p1(secret_res[])" true
expect $M "attacker_p1(secret_rk[])" true
expect $M "attacker_p1(secret_rkw[])" true
expect $M "attacker_p1(secret_ans[])" true
expect $M "attacker_p1(secret_code[])" true
expect $M "inj-event(WAccepted(o,r)) ==> inj-event(AAccepted(o,r))" true
expect $M "event(AAccepted(o,r)) ==> event(AOfferSent(o))" true
expect $M "inj-event(AGotMsg1(o,r)) ==> inj-event(WSentMsg1(o,r))" true
expect $M "event(AGotHello(o,x,h,b)) ==> event(WSentHello(o,x,h,b))" true
expect $M "event(WGotHello(r,z,l)) ==> event(ASentHello(r,z,l))" true
expect $M "inj-event(WGotReq(r,m)) ==> inj-event(ASentReq(r,m))" true
expect $M "inj-event(AGotRes(r,m)) ==> inj-event(WSentRes(r,m))" true
expect $M "inj-event(WGotQuery(r,q,x)) ==> inj-event(ASentQuery(r,q,x))" true
expect $M "inj-event(AGotAns(r,q,a)) ==> inj-event(WSentAns(r,q,a))" true
expect $M "event(WCode(r,x,k)) ==> event(ACode(r,x,k))" true
expect $M "event(WRekeyed(r,n)) ==> event(ARekeyed(r,n))" true
expect $M "event(AOffRekeyed(r,n)) ==> event(WAccRekeyed(r,n))" true
expect $M "event(ARoot2(r,n)) && event(WRoot2(r,n2)) ==> n = n2" true
expect $M "inj-event(WGotRk(n,m)) ==> inj-event(ASentRk(n,m))" true
expect $M "inj-event(AGotRkW(n,m)) ==> inj-event(WSentRkW(n,m))" true
expect $M "event(WGotRevoke(r,b)) ==> event(ASentRevoke(r))" true
expect $M "event(AShows(o,r,s)) && event(WShows(o2,r2_1,s)) ==> r = r2_1" true
expect $M "not event(WShows(o,r,s))" false
expect $M "not event(AGotRes(r,m))" false
expect $M "not event(AGotAns(r,q,a))" false
expect $M "not event(WRekeyed(r,n))" false
expect $M "not event(WCode(r,x,k))" false
expect $M "not event(AReadCopy(false))" false
expect $M "not event(WReadCopy(false))" false
expect $M "not event(AGotHello(o,x,h,b))" false
expect $M "not event(WGotHello(r,z,l))" false
expect $M "not event(AOffRekeyed(r,n))" false
expect $M "not event(AReadAcc(true,false))" false
expect $M "not (event(AAccOffering(r,n,true)) && event(WRekeyed(r,n)))" false
expect $M "not event(WGotRk(n,m))" false
expect $M "not event(AGotRkW(n,m))" false
expect $M "not event(WGotRevoke(r,false))" false
expect $M "not event(WGotRevoke(r,true))" false

# every query of the model has an expectation above
nq=$(grep -c "^RESULT" connect.pv.out || true)
if [ "$nq" -ne "$nmain" ]; then echo "FAIL connect.pv: $nq queries, $nmain expected results"; fail=1
else echo "ok   connect.pv: all $nq queries checked"; fi

O="$tmp/offer_public.pv"
# with the rekey cut the model has no phase 1, so secrecy prints without _p1
expect "$O" "not attacker(secret_req[])" false
expect "$O" "inj-event(WAccepted(o,r)) ==> inj-event(AAccepted(o,r))" false
expect "$O" "inj-event(AGotMsg1(o,r)) ==> inj-event(WSentMsg1(o,r))" false
expect "$O" "not attacker(secret_ans[])" false
expect "$O" "inj-event(AGotAns(r,q,a)) ==> inj-event(WSentAns(r,q,a))" false
expect "$O" "not attacker(secret_code[])" false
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
expect "$L" "attacker_p1(secret_rkw[])" true

F="$tmp/fresh_copy.pv"
expect "$F" "event(WRekeyed(r,n)) ==> event(ARekeyed(r,n))" false
expect "$F" "not event(WReadCopy(false))" false

F="$tmp/fresh_copy_w.pv"
expect "$F" "event(AOffRekeyed(r,n)) ==> event(WAccRekeyed(r,n))" false
expect "$F" "not event(AReadAcc(true,false))" false

S="$tmp/leak_state.pv"
expect "$S" "attacker_p1(secret_req[])" true
expect "$S" "attacker_p1(secret_res[])" true
expect "$S" "attacker_p1(secret_ans[])" true
expect "$S" "attacker_p1(secret_rk[])" false
expect "$S" "attacker_p1(secret_rkw[])" false
expect "$S" "attacker_p1(secret_code[])" false

R="$tmp/leak_old_root.pv"
expect "$R" "attacker_p1(secret_req[])" false
expect "$R" "attacker_p1(secret_res[])" false
expect "$R" "attacker_p1(secret_ans[])" false

T="$tmp/no_tie.pv"
expect "$T" "event(ARoot2(r,n)) && event(WRoot2(r,n2)) ==> n = n2" false

V="$tmp/revoke_new.pv"
expect "$V" "not event(WGotRevoke(r,false))" true
expect "$V" "not event(WGotRevoke(r,true))" false
expect "$V" "event(WGotRevoke(r,b)) ==> event(ASentRevoke(r))" true

C="$tmp/hello_clear.pv"
expect "$C" "event(AGotHello(o,x,h,b)) ==> event(WSentHello(o,x,h,b))" false
expect "$C" "event(WGotHello(r,z,l)) ==> event(ASentHello(r,z,l))" false
expect "$C" "not event(AGotHello(o,x,h,b))" false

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

# relay.pv (§3, §3.1, §8): the records each set of operators pools, and what
# the set links. One relay for both sides holds RA and RW together.
#   one operator alone, or one relay with the directory  never the two addresses
#   one relay with the directory   that client's address with its mailbox ids
#   both relays, or one for both   the two addresses, by timing
#   directory, keys fetched direct  both addresses and their ids, with no relay
relay_case() { # name, then the LEAK markers to fill
  local out="$tmp/relay_$1.pv" m; shift
  cp relay.pv "$out"
  for m in "$@"; do
    case $m in
      RA) sed 's/^(\*LEAK_RA\*)$/  | out(c, rrec(addrA, t, eA))/' "$out" > "$out.k" ;;
      RW) sed 's/^(\*LEAK_RW\*)$/  | out(c, rrec(addrW, t, eW))/' "$out" > "$out.k" ;;
      D)  sed 's/^(\*LEAK_D\*)$/  | out(c, (drec(t, eA, idF), drec(t, eW, idF)))/' "$out" > "$out.k" ;;
      K)  sed 's/^(\*LEAK_K\*)$/  | out(c, (krec(addrA, t), krec(addrW, t)))/' "$out" > "$out.k" ;;
    esac
    cmp -s "$out" "$out.k" && { echo "relay case $out: $m did not apply"; fail=1; }
    mv "$out.k" "$out"
  done
  "$PV" "$out" > "$out.out" 2>&1 || { echo "proverif failed on $out"; tail -5 "$out.out"; fail=1; }
}
relay_expect() { # name, A's address with an id, W's address with an id, the two addresses
  expect "$tmp/relay_$1.pv" "not attacker(ip_id(addrA[],idF[]))" "$2"
  expect "$tmp/relay_$1.pv" "not attacker(ip_id(addrW[],idF[]))" "$3"
  expect "$tmp/relay_$1.pv" "not attacker(ip_ip(addrA[],addrW[]))" "$4"
}
relay_case ra RA;             relay_expect ra true true true
relay_case rw RW;             relay_expect rw true true true
relay_case dir D;             relay_expect dir true true true
relay_case ra_dir RA D;       relay_expect ra_dir false true true
relay_case rw_dir RW D;       relay_expect rw_dir true false true
relay_case both RA RW;        relay_expect both true true false
relay_case all RA RW D;       relay_expect all false false false
relay_case dir_fetch D K;     relay_expect dir_fetch false false false

# move.pv (a rekey that carries the mailbox's location) and four controls:
#   location not from A's configuration  a relay that answers for it reads the ids
#   keys_hash not checked       the client seals to any key: secrecy fails
#   copy with another location  the two sides end at different locations
#   no tie rule                 crossing offers do too
cp move.pv "$tmp/move.pv"
sed 's/^    in(cfg, loc1: bitstring);$/    in(c, loc1: bitstring);/' move.pv > "$tmp/move_cfg_public.pv"
sed 's/if H((l_keys, keys)) = kh(\*CHECK\*) then/if true then/' move.pv > "$tmp/move_no_check.pv"
sed 's/let loc2 = loc(\*COPY\*) in/let loc2 = loc0 in/' move.pv > "$tmp/move_copy.pv"
sed 's/if woff = false(\*TIE\*) then/if true then/' move.pv > "$tmp/move_no_tie.pv"
for f in "$tmp/move_cfg_public.pv" "$tmp/move_no_check.pv" "$tmp/move_copy.pv" "$tmp/move_no_tie.pv"; do
  cmp -s move.pv "$f" && { echo "control $(basename "$f"): edit did not apply"; fail=1; }
done
for f in "$tmp/move.pv" "$tmp/move_cfg_public.pv" "$tmp/move_no_check.pv" "$tmp/move_copy.pv" "$tmp/move_no_tie.pv"; do
  "$PV" "$f" > "$f.out" 2>&1 || { echo "proverif failed on $f"; tail -5 "$f.out"; fail=1; }
done
V="$tmp/move.pv"
AGREE="event(AAt(r_7,n,l)) && event(WAt(r_7,m,k_1)) ==> l = k_1"
expect "$V" "attacker_p1(id_new[])" true
expect "$V" "not attacker(id_old[])" true
expect "$V" "attacker_p1(id_old[])" false
expect "$V" "$AGREE" true
expect "$V" "event(WAt(r_7,n,(dir1,d_9))) ==> event(AOffers(r_7,(dir1,d_9)))" true
expect "$V" "not event(AMoved(r_7))" false
expect "$V" "not event(WMoved(r_7))" false
expect "$V" "not event(WOfferWon(r_7))" false
[ "$(grep -c '^RESULT' "$V.out")" = 8 ] || { echo "FAIL move.pv: query count changed"; fail=1; }
expect "$tmp/move_cfg_public.pv" "attacker_p1(id_new[])" false
expect "$tmp/move_no_check.pv" "attacker_p1(id_new[])" false
expect "$tmp/move_copy.pv" "$AGREE" false
expect "$tmp/move_no_tie.pv" "$AGREE" false

rm -f connect.pv.out
[ $fail -eq 0 ] && echo "model: all expectations met" || echo "model: FAILED"
exit $fail
