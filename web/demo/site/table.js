// The table: the app side. It pairs one demo wallet per seat, asks each
// seated guest for one payment to four payees, and shows every message
// the mailbox stores for it.
//
// A real dinner: `?pay=<pizza>,<drinks>,<coffee>,<tip>` names four shielded payees
// and `?wallet=` the guests' wallet pairing link prefix (CONNECT §2.1), and the
// guests' own wallets pay; without them demo wallets answer and nothing is sent.
import initApp, { AppPairing, Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { route, routeQuery, seconds, now, sleep, retry, waitFor, hex, shortId, same, zec } from "./common.js";

const q = new URLSearchParams(location.search);
const PAY = q.get("pay")?.split(",") ?? null; // four shielded payees: a real dinner
const REAL = PAY?.length === 4;
const SEATS = 4;
const MAX_ZAT = 5_000_000n; // 0.05 ZEC: the most one request may ask for
const OFFER_SECS = seconds("offerSecs", 300n); // how long one seat's QR code stays valid
// One guest's share, about $26 at $654 a ZEC: pizza $14, drinks $5, coffee $4, tip $3.
const BILL = [["Pizza", 2_100_000n], ["Drinks", 800_000n], ["Coffee", 600_000n], ["Tip", 500_000n]]
  .map(([label, zat], i) => [label, REAL ? PAY[i] : i + 1, zat]);
const SHARE_ZAT = BILL.reduce((sum, [, , zat]) => sum + zat, 0n);

const $ = (id) => document.getElementById(id);
const seats = Array.from({ length: SEATS }, (_, i) => ({ n: i + 1, session: null }));
const tags = new Map(); // mailbox id (hex) → what the message was
const settle = []; // ids stored while settling, in order

await initApp();
await initWallet();
$("modePill").textContent = REAL ? "Real Zcash · your own wallet pays" : "Demo wallets · no real money · nothing goes on chain";
$("step4").hidden = REAL;
$("billTitle").textContent = `The bill · ${zec(SHARE_ZAT)} ZEC each`;
$("billNote").textContent = `${BILL.map(([label, , zat]) => `${label} ${zec(zat)}`).join(" · ")}, paid in one transaction`;
$("centreNote").textContent = REAL ? "Opens your Zcash wallet" : "Opens a demo wallet in your phone's browser";
const mailbox = watch(new Mailbox(route()));
render();
step(1);
openSeats();
$("billBtn").onclick = bringBill;
$("againBtn").onclick = () => location.reload();
$("buildLink").href = `play.html${routeQuery()}`;

/** The mailbox, logging each frame stored (PUT) or collected (GET) on the server panel. */
function watch(mb) {
  const log = (op, id) => {
    const box = $("log");
    if (box.firstElementChild?.classList.contains("muted")) box.replaceChildren();
    const row = document.createElement("div");
    row.className = "msg";
    row.innerHTML = `<span></span><span class="muted"></span>`;
    row.firstChild.textContent = shortId(id);
    row.lastChild.textContent = `${op === "PUT" ? "stored" : "picked up"} · 4096 bytes`;
    box.prepend(row);
    while (box.children.length > 14) box.lastChild.remove();
  };
  return {
    route: mb.route,
    put: async (id, frame) => { await mb.put(id, frame); log("PUT", id); },
    get: async (id) => { const f = await mb.get(id); if (f) log("GET", id); return f; },
    delete: (id) => mb.delete(id),
  };
}

/** Offers the next free seat until every seat is taken; an offer that expires is replaced. */
async function openSeats() {
  while (seats.some((s) => !s.session)) {
    const r = mailbox.route;
    const pairing = new AppPairing(r.relay, r.ohttpRelay, r.keysHash, "The table", MAX_ZAT, now(), OFFER_SECS);
    const m0 = pairing.msg0();
    await retry(() => mailbox.put(m0.id, m0.frame));
    showOffer(pairing.offerText());
    const id = pairing.msg1Id();
    const frame = await waitFor(mailbox, id, pairing.expiry());
    if (!frame) { pairing.free(); continue; }
    let paired;
    try {
      paired = pairing.onMsg1(id, frame, now());
    } catch (e) {
      console.warn("message 1 refused:", e.message);
      pairing.free();
      continue;
    }
    const seat = seats.find((s) => !s.session);
    seat.session = pairing.takeSession();
    seat.name = paired.walletName;
    seat.code = paired.confirmationCode;
    pairing.free();
    await retry(() => mailbox.put(paired.msg2.id, paired.msg2.frame));
    await retry(() => mailbox.delete(id));
    render();
  }
  $("qr").replaceChildren();
  $("qr").removeAttribute("href");
  $("qr").hidden = true;
  $("centreTitle").textContent = "Every seat is taken";
  $("centreNote").textContent = "Send the bill when everyone has checked their code";
}

function showOffer(offerText) {
  const dir = location.pathname.replace(/[^/]*$/, "");
  const link = q.get("wallet") ? `${q.get("wallet")}#${offerText}` : `${location.origin}${dir}wallet.html${routeQuery()}#${offerText}`;
  $("qr").innerHTML = qrSvg(link, "#1C1C1C", "#FFFFFF");
  $("qr").href = link;
}

/** Highlights step n of the four at the top; earlier steps read as done. */
function step(n) {
  for (let i = 1; i <= 4; i++) {
    $(`step${i}`).className = i < n ? "done" : i === n ? "now" : "";
  }
}

function render() {
  const taken = seats.filter((s) => s.session).length;
  if (taken > 0 && !seats.some((s) => s.requestId)) step(2);
  $("billBtn").disabled = taken === 0 || seats.some((s) => s.requestId);
  const card = (s) => {
    const el = document.createElement("div");
    if (!s.session) {
      el.className = "seat empty";
      el.textContent = `Seat ${s.n}`;
      return el;
    }
    el.className = "seat";
    el.innerHTML = `<div class="row"><span class="name"></span><span class="code"></span></div><div class="soft" style="font-size:14px"></div>`;
    el.querySelector(".name").textContent = s.name;
    el.querySelector(".code").textContent = s.code;
    el.querySelector(".soft").textContent = s.state ?? "Joined · your phone should show this code";
    return el;
  };
  $("seats").replaceChildren(...seats.map(card));
}

/** One request per seated guest, then each answer. */
async function bringBill() {
  const seated = seats.filter((s) => s.session);
  for (const s of seated) {
    const payees = BILL.map(([label, to, zat]) => new Payee(REAL ? to : demoAddress(to), zat, label));
    const sent = s.session.requestPayment(payees);
    s.requestId = sent.id;
    s.state = "Bill sent · waiting for their phone";
    tag(sent.outgoing.id, `${s.name} → pay request`, `Pizza, drinks, coffee, tip · ${zec(SHARE_ZAT)} ZEC`);
    await retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));
  }
  step(3);
  render();
  await Promise.all(seated.map(awaitResult));
  if (REAL) {
    const paid = seated.filter((s) => s.state.startsWith("Paid")).length;
    $("centreTitle").textContent = paid === seated.length ? "Everyone paid" : `${paid} of ${seated.length} paid`;
    $("centreNote").textContent = "Each guest paid pizza, drinks, coffee and tip in one shielded transaction";
    return;
  }
  step(4);
  startGame(seated);
}

/** A guest who never answers (they dropped the connection when the codes differed) does not hold up the table. */
const ANSWER_SECS = seconds("answerSecs", 180n);

async function awaitResult(s) {
  const end = now() + ANSWER_SECS;
  while (now() < end) {
    for (const id of s.session.pollIds(4n)) {
      const frame = await retry(() => mailbox.get(id));
      if (!frame) continue;
      const ev = s.session.receive(id, frame);
      await retry(() => mailbox.delete(id));
      if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
      if (ev.kind === "paymentResult" && same(ev.requestId, s.requestId)) {
        const approved = ev.status === "notBuilt" || ev.status === "broadcast";
        s.state = ev.status === "broadcast" ? `Paid ✓ · transaction ${hex(ev.txid).slice(0, 12)}…`
          : ev.status === "notBuilt" ? "Approved · demo wallet, nothing sent"
          : ev.status === "declined" ? "Declined" : `Answered ${ev.status}`;
        tag(id, `${s.name} ← result`, approved ? (ev.status === "broadcast" ? "paid" : "approved") : ev.status);
        render();
        return;
      }
    }
    await sleep(1000);
  }
  s.state = "No answer from this phone";
  render();
}

function tag(id, what, detail) {
  tags.set(hex(id), { what, detail });
  settle.push(id);
}

/** "Which message is <guest>'s payment?": the settle's messages, shuffled; a tap reveals them all. */
function startGame(seated) {
  const target = seated[Math.floor(Math.random() * seated.length)];
  const targetId = settle.find((id) => tags.get(hex(id)).what === `${target.name} → pay request`);
  const ids = [...settle].sort(() => Math.random() - 0.5);
  $("gameTitle").textContent = `You are the server. Which message is ${target.name}’s payment?`;
  $("gameNote").textContent = `These are the ${ids.length} messages the server held while the bill was paid: ${seated.length} bills, ${ids.length - seated.length} answers. Tap one.`;
  const grid = $("grid");
  grid.replaceChildren(...ids.map((id) => {
    const b = document.createElement("button");
    b.className = "blob";
    b.innerHTML = `<span></span><small>4096 B</small>`;
    b.firstChild.textContent = shortId(id);
    b.onclick = () => reveal(ids, id, targetId, target.name);
    return b;
  }));
  $("game").hidden = false;
}

function reveal(ids, guess, targetId, name) {
  const right = same(guess, targetId);
  $("gameKicker").textContent = "THE REVEAL";
  $("gameTitle").textContent = right
    ? `You found it: ${shortId(guess)}. A lucky guess — 1 in ${ids.length}.`
    : `You guessed ${shortId(guess)}. That was ${tags.get(hex(guess)).what.replace(/ [→←].*/, "")}’s ${tags.get(hex(guess)).what.includes("←") ? "answer" : "request"}.`;
  $("gameNote").textContent = `${name}’s payment was ${shortId(targetId)}: one message carrying all four payees. A server can only guess: every message is the same size and opens only with keys the two ends agreed through X25519 + ML-KEM-768.`;
  $("gameFoot").textContent = `Server saw: ${ids.length} random ids, ${ids.length} × 4096 bytes. Server never saw: names, amounts, addresses, who paid whom.`;
  $("grid").replaceChildren(...ids.map((id) => {
    const t = tags.get(hex(id));
    const d = document.createElement("div");
    d.className = "blob" + (same(id, targetId) ? " hit" : same(id, guess) ? " guess" : "");
    d.innerHTML = `<span></span><b></b><small></small>`;
    d.children[0].textContent = shortId(id);
    d.children[1].textContent = t.what;
    d.children[2].textContent = same(id, guess) ? `your guess · ${t.detail}` : t.detail;
    return d;
  }));
}
