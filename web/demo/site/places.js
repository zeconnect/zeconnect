// Three places, one phone: each place is its own app, paired with the same
// demo wallet through its own QR code. Each asks for different access
// modules (docs/ACCESS.md): the box office for "can you afford it" and an
// address, and it can ask for a payment; the club and the explorer pair
// view only (ACCESS §3) and ask for a sign-in, an address and history. The
// table at the foot compares what each place learned.
import initApp, { AppPairing, Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { route, routeQuery, seconds, now, sleep, retry, waitFor, hex, zec } from "./common.js";

const OFFER_SECS = seconds("offerSecs", 300n);
const TICKET_ZAT = 30_000_000n;
const OTHER_AMOUNTS = [5_000_000n, 45_000_000n, 20_000_000n, 12_000_000n, 40_000_000n];
const ML_DSA_65 = 2;
const MODULE_NAMES = { 1: "address", 2: "sign-in", 4: "its transactions", 8: "can you afford", 16: "whole history" };

const PLACES = [
  {
    name: "The box office",
    kind: "Sells tickets · can ask you to pay",
    maxZat: 50_000_000n,
    modules: 8 | 1,
    actions: [
      ["Can you afford the 0.30 ZEC ticket?", 8, (p) => canPay(p, TICKET_ZAT)],
      ["Ask about another amount", 8, (p) => canPay(p, OTHER_AMOUNTS[p.asked++ % OTHER_AMOUNTS.length])],
      ["Sell you a ticket", 0, sell],
      ["What became of the ticket payment?", -1, status],
      ["Your address, for refunds", 1, address],
    ],
  },
  {
    name: "Nightjar club",
    kind: "Members only · can't ask you to pay",
    origin: "https://nightjar.example",
    maxZat: 0n,
    modules: 2 | 1,
    actions: [
      ["Sign in", 2, signIn],
      ["Your address", 1, address],
      ["Try to charge you", 0, charge],
    ],
  },
  {
    name: "Block explorer",
    kind: "Shows transactions · can't ask you to pay",
    origin: "https://explorer.example",
    maxZat: 0n,
    modules: 4 | 16 | 1 | 2,
    actions: [
      ["Show your transactions", 4 | 16, history],
      ["Your address", 1, address],
      ["Sign in", 2, signIn],
    ],
  },
];

const $ = (id) => document.getElementById(id);
await initApp();
await initWallet();
const mailbox = new Mailbox(route());
const learned = { address: ["", "", ""], key: ["", "", ""] };
$("tableLink").href = `index.html${routeQuery()}`;
PLACES.forEach((p, i) => {
  Object.assign(p, { i, session: null, granted: 0, asked: 0, asks: new Map(), requestId: null, answered: false, keySeen: "" });
  $(`col${i}`).textContent = p.name;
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
    <div class="chips"></div><div class="actions"></div><div class="out"></div>`;
  root.querySelector(".kind").textContent = p.kind;
  root.querySelector("h2").textContent = p.name;
  const el = { root, qr: root.querySelector(".qr"), state: root.querySelector(".state"), chips: root.querySelector(".chips"), actions: root.querySelector(".actions"), out: root.querySelector(".out") };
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

/** A button is live when the session holds what it needs: a module bit, a session (0), or a payment's answer (-1). */
function render(p) {
  p.el.chips.replaceChildren(...Object.entries(MODULE_NAMES).filter(([bit]) => p.modules & bit).map(([bit, name]) => {
    const c = document.createElement("span");
    c.className = p.granted & bit ? "chip" : "chip off";
    c.textContent = name;
    return c;
  }));
  p.actions.forEach(([, need], k) => {
    const b = p.el.buttons[k];
    b.hidden = !p.session;
    b.disabled = !p.session || (need > 0 && !(p.granted & need)) || (need === -1 && !p.answered);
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
    say(p, `Asked to see: ${names(p.modules)}`);
    await post(p.session.requestAccess(p.modules));
    render(p);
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
      const lost = p.granted & ~ev.modules;
      p.granted = ev.modules;
      say(p, ev.requestId.every((b) => b === 0)
        ? `The phone stopped sharing: ${names(lost)}`
        : `The phone shared: ${names(p.granted)}`);
      break;
    }
    case "address":
      say(p, ev.address, true);
      say(p, "Its own address for you:");
      learned.address[p.i] = ev.address;
      compare();
      break;
    case "signIn":
      if (ev.status !== "signed") {
        say(p, ev.status === "declined" ? "The phone said not now" : "No signature it accepts");
        break;
      }
      {
        const key = hex(ev.publicKey.slice(0, 6));
        const again = p.keySeen === key ? " Welcome back: the same key as before." : "";
        say(p, `Signed in as key ${key}… (ML-DSA-65: ${ev.publicKey.length}-byte key, ${ev.signature.length}-byte signature, checked).${again}`);
        p.keySeen = key;
        learned.key[p.i] = key;
        compare();
      }
      break;
    case "history":
      if (!ev.read) { say(p, "The phone could not read its history"); break; }
      if (ev.entries.length === 0) {
        say(p, p.granted & 16 ? "No transactions in the time it may see" : "Nothing yet: it sees only payments to or from this place");
        break;
      }
      for (const e of [...ev.entries].reverse()) {
        say(p, `${day(e.time)} · ${e.inZat ? `+${zec(e.inZat)}` : `−${zec(e.outZat)}`} ZEC · block ${e.height}`);
      }
      say(p, `${ev.entries.length} pretend transactions since ${day(ev.since)}:`);
      break;
    case "canPay": {
      const zat = p.asks.get(hex(ev.queryId));
      say(p, ev.status === "limited"
        ? `${zec(zat)} ZEC? No answer: the phone answers at most 4 amounts a day`
        : `${zec(zat)} ZEC? ${ev.status === "yes" ? "Yes" : "No"}. That is all it learns about the balance.`);
      break;
    }
    case "paymentResult":
      p.answered = true;
      say(p, ev.status === "notBuilt" ? "Ticket approved (demo wallet: nothing was sent)" : ev.status === "declined" ? "Ticket declined" : `Ticket: ${ev.status}`);
      break;
    case "requestStatus":
      say(p, `Asked again later, the phone says: ${ev.status === "notBuilt" ? "approved, not sent (demo)" : ev.status}`);
      break;
    case "revoked":
      p.session = null;
      p.granted = 0;
      say(p, "The phone disconnected. This place can't reach it any more.");
      break;
  }
  render(p);
}

const names = (bits) => Object.entries(MODULE_NAMES).filter(([bit]) => bits & bit).map(([, n]) => n).join(", ") || "nothing";

function canPay(p, zat) {
  const sent = p.session.queryCanPay(zat);
  p.asks.set(hex(sent.id), zat);
  return post(sent);
}

function address(p) {
  return post(p.session.queryAddress());
}

function history(p) {
  return post(p.session.queryHistory(0n));
}

function signIn(p) {
  const t = now();
  return post(p.session.requestSignIn(p.origin, crypto.getRandomValues(new Uint8Array(32)), t, t + 600n, [ML_DSA_65]));
}

function sell(p) {
  const sent = p.session.requestPayment([new Payee(demoAddress(4), TICKET_ZAT, "Ticket")]);
  p.requestId = sent.id;
  p.answered = false;
  say(p, `Asked for 0.30 ZEC. Request code ${p.session.requestCode(sent.id)}: the phone shows the same.`);
  render(p);
  return post(sent);
}

function status(p) {
  return post(p.session.queryRequestStatus(p.requestId));
}

/** A view-only place: the binding refuses the request before anything is sent. */
function charge(p) {
  const sent = p.session.requestPayment([new Payee(demoAddress(4), 1_000_000n, "Cover charge")]);
  say(p, "The request was sent");
  return post(sent);
}

/** The comparison table, and whether any two places got the same value. */
function compare() {
  for (const [row, values] of [["rowAddress", learned.address], ["rowKey", learned.key]]) {
    $(row).querySelectorAll("td").forEach((cell, i) => {
      const v = values[i];
      cell.className = "mono";
      cell.textContent = !v ? "—" : v.length > 24 ? `${v.slice(0, 14)}…${v.slice(-8)}` : `${v}…`;
    });
  }
  const rows = [learned.address, learned.key].map((vs) => vs.filter(Boolean));
  const clash = rows.some((vs) => new Set(vs).size < vs.length);
  $("verdict").textContent = clash
    ? "Two places got the same value: they could link you."
    : rows.some((vs) => vs.length > 1)
      ? "No. Each place got its own address and its own sign-in key. Nothing they hold links them to each other."
      : "Ask a second place for your address or a sign-in to compare.";
}
