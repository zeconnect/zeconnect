// Three places, one phone: each place is its own app, paired with the same
// demo wallet through its own QR code. A place asks for an access module
// (docs/ACCESS.md) only when a button needs it, and the phone answers yes or
// no. The box office books tickets (a payment) and refunds them to the
// address it is given; the club and the explorer pair view only (ACCESS §3):
// the club signs you in, and the explorer shows your payments as soon as
// you connect, once the phone agrees.
import initApp, { AppPairing, Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { route, routeQuery, seconds, now, sleep, retry, waitFor, hex, zec } from "./common.js";

const OFFER_SECS = seconds("offerSecs", 300n);
const TICKET_ZAT = 30_000_000n;
const ML_DSA_65 = 2;
const ADDRESS = 1, SIGN_IN = 2, FULL_HISTORY = 16;

const PLACES = [
  {
    name: "The box office",
    kind: "Buy tickets, get refunds",
    maxZat: 50_000_000n,
    actions: [
      ["Book a ticket", () => true, book],
      ["Get a refund", (p) => p.booked, (p) => need(p, ADDRESS, refund)],
    ],
  },
  {
    name: "Nightjar club",
    kind: "Members sign in · can't ask you to pay",
    origin: "https://nightjar.example",
    maxZat: 0n,
    actions: [["Sign in", () => true, (p) => need(p, SIGN_IN, signIn)]],
  },
  {
    name: "Block explorer",
    kind: "Shows your payments · can't ask you to pay",
    maxZat: 0n,
    onConnect: (p) => need(p, FULL_HISTORY, history),
    actions: [["Show my payments", () => true, (p) => need(p, FULL_HISTORY, history)]],
  },
];

const $ = (id) => document.getElementById(id);
await initApp();
await initWallet();
const mailbox = new Mailbox(route());
$("tableLink").href = `index.html${routeQuery()}`;
PLACES.forEach((p, i) => {
  Object.assign(p, { i, session: null, granted: 0, booked: false, next: null, keySeen: "", who: "" });
  p.el = card(p);
  $("places").append(p.el.root);
  run(p);
});

function card(p) {
  const root = document.createElement("section");
  root.className = "place";
  root.id = `place${p.i}`;
  root.innerHTML = `<div class="kind"></div><h2></h2>
    <a class="qr" target="_blank" aria-label="Open the demo wallet for this place"></a>
    <div class="soft state">Scan with your phone</div>
    <div class="actions"></div><div class="out"></div>`;
  root.querySelector(".kind").textContent = p.kind;
  root.querySelector("h2").textContent = p.name;
  const el = { root, qr: root.querySelector(".qr"), state: root.querySelector(".state"), actions: root.querySelector(".actions"), out: root.querySelector(".out") };
  el.buttons = p.actions.map(([label, , act]) => {
    const b = document.createElement("button");
    b.className = "secondary";
    b.textContent = label;
    b.hidden = true;
    b.onclick = async () => {
      try {
        await act(p);
      } catch (e) {
        say(p, `Refused before sending: ${e.message}`);
      }
    };
    el.actions.append(b);
    return b;
  });
  return el;
}

/** Shows `line` at the top of the place's results (`mono` for an address). */
function say(p, line, mono = false) {
  const d = document.createElement("div");
  if (mono) d.className = "mono";
  d.textContent = line;
  p.el.out.prepend(d);
  while (p.el.out.children.length > 7) p.el.out.lastChild.remove();
}

/** A button shows once connected, and is live when its condition holds and nothing is waiting on the phone. */
function render(p) {
  p.actions.forEach(([, ok], k) => {
    const b = p.el.buttons[k];
    b.hidden = !p.session;
    b.disabled = !p.session || !ok(p) || !!p.next;
  });
}

/** Pairs through a QR code, replaced when it expires, then serves the session. */
async function run(p) {
  for (;;) {
    const r = mailbox.route;
    const pairing = new AppPairing(r.relay, r.ohttpRelay, r.keysHash, p.name, p.maxZat, now(), OFFER_SECS);
    const m0 = pairing.msg0();
    await retry(() => mailbox.put(m0.id, m0.frame));
    const dir = location.pathname.replace(/[^/]*$/, "");
    const link = `${location.origin}${dir}wallet.html${routeQuery()}#${pairing.offerText()}`;
    p.el.qr.innerHTML = qrSvg(link, "#1C1C1C", "#FFFFFF");
    p.el.qr.href = link;
    const id = pairing.msg1Id();
    const frame = await waitFor(mailbox, id, pairing.expiry());
    if (!frame) { pairing.free(); continue; }
    let paired;
    try {
      paired = pairing.onMsg1(id, frame, now());
    } catch (e) {
      say(p, `This phone can't connect here: ${e.message}`);
      pairing.free();
      continue;
    }
    p.session = pairing.takeSession();
    pairing.free();
    await retry(() => mailbox.put(paired.msg2.id, paired.msg2.frame));
    await retry(() => mailbox.delete(id));
    p.el.qr.remove();
    p.el.state.innerHTML = `Connected to <b></b> · code <span class="code"></span>`;
    p.el.state.querySelector("b").textContent = paired.walletName;
    p.el.state.querySelector(".code").textContent = paired.confirmationCode;
    p.who = paired.walletName;
    render(p);
    if (p.onConnect) await p.onConnect(p);
    return serve(p);
  }
}

const post = (sent) => retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));

async function serve(p) {
  while (p.session) {
    for (const id of p.session.pollIds(4n)) {
      const frame = await retry(() => mailbox.get(id));
      if (!frame) continue;
      const ev = p.session.receive(id, frame);
      await retry(() => mailbox.delete(id));
      if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
      handle(p, ev);
      if (!p.session) return;
    }
    await sleep(1000);
  }
}

const day = (secs) => new Date(Number(secs) * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });

function handle(p, ev) {
  switch (ev.kind) {
    case "accessGrant": {
      p.granted = ev.modules;
      const next = p.next;
      p.next = null;
      if (next && p.granted & next.bit) next.then(p);
      else if (next) say(p, "Your phone said no. Nothing was shared.");
      break;
    }
    case "address":
      p.booked = false;
      say(p, `Refund of ${zec(TICKET_ZAT)} ZEC sent to a private address only this box office knows. (Demo: nothing is sent.)`);
      break;
    case "signIn":
      if (ev.status !== "signed") {
        say(p, "Your phone said not now.");
        break;
      }
      {
        const key = hex(ev.publicKey.slice(0, 6));
        say(p, p.keySeen === key ? `Welcome back, ${p.who}!` : `Welcome, ${p.who}! You're signed in, no password needed.`);
        p.keySeen = key;
      }
      break;
    case "history":
      if (!ev.read) { say(p, "Your phone could not read its payments."); break; }
      p.el.out.replaceChildren();
      for (const e of [...ev.entries].reverse()) {
        say(p, `${day(e.time)} · ${e.inZat ? `received ${zec(e.inZat)}` : `paid ${zec(e.outZat)}`} ZEC`);
      }
      say(p, ev.entries.length ? `${p.who}'s payments, last 30 days (pretend):` : "No payments in the last 30 days.");
      break;
    case "paymentResult":
      p.booked = ev.status === "notBuilt";
      say(p, p.booked ? "Ticket booked! (Demo: nothing was paid.)" : "You said no. No ticket.");
      break;
    case "revoked":
      p.session = null;
      p.next = null;
      say(p, "Your phone disconnected.");
      break;
  }
  render(p);
}

/** Runs `then` now if the phone already shares `bit`, else asks the phone first. */
function need(p, bit, then) {
  if (p.granted & bit) return then(p);
  p.next = { bit, then };
  render(p);
  say(p, "Asking your phone…");
  return post(p.session.requestAccess(bit));
}

const refund = (p) => post(p.session.queryAddress());
const history = (p) => post(p.session.queryHistory(0n));

function signIn(p) {
  const t = now();
  return post(p.session.requestSignIn(p.origin, crypto.getRandomValues(new Uint8Array(32)), t, t + 600n, [ML_DSA_65]));
}

function book(p) {
  const sent = p.session.requestPayment([new Payee(demoAddress(4), TICKET_ZAT, "Ticket")]);
  say(p, `Check your phone: ${zec(TICKET_ZAT)} ZEC, code ${p.session.requestCode(sent.id)}.`);
  return post(sent);
}
