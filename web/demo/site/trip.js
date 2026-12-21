// A travel assistant that has the person's own wallet pay for what it books,
// over zeconnect. The wallet is connected once, in the setup card (the
// README's Usage block, pkg/usage.js); after that the assistant sends each
// payment request straight to the wallet, with nothing to scan, and books
// only when the wallet answers that the payment was sent. The assistant is
// scripted: a hotel room, then an airport taxi. The query string names the
// payee (`payTo`, a shielded address) and the wallet's pairing link prefix
// (`wallet`, CONNECT §2.1); without them it pays a demo testnet address
// through the demo wallet of wallet.html, which sends nothing.
import init, { Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { pair, pay } from "./pkg/usage.js";
import { route, routeQuery, zec, hex } from "./common.js";

const MAX_ZAT = 10_000_000n; // 0.1 ZEC: the most the assistant may ever ask for in one request
// What the scripted assistant books, in order; prices at about $654 a ZEC.
const SCRIPT = [
  { ask: "Book me a hotel in Lisbon for Friday", found: "I found a room:", item: "Guesthouse in Alfama",
    detail: "Lisbon · Friday, one night · double room", zat: 8_000_000n, booked: "Your room is booked for Friday." },
  { ask: "Also book a taxi from the airport", found: "I found a taxi:", item: "Airport taxi",
    detail: "Lisbon airport → Alfama · Friday, 6 pm", zat: 2_000_000n, booked: "Your taxi will meet you at arrivals." },
];

const $ = (id) => document.getElementById(id);
const q = new URLSearchParams(location.search);
const mailbox = new Mailbox(route());
const page = { show, confirm: () => {}, save: async () => {} };
let session = null;
let turn = 0;

await Promise.all([init(), initWallet()]);
const payTo = q.get("payTo") ?? demoAddress(6);
$("net").textContent = q.get("payTo") ? "Real Zcash" : "Demo wallet · no real money";
$("connectBtn").onclick = () => connect().catch((err) => { $("setupNote").textContent = `Could not connect: ${err.message}`; });
$("ask").onsubmit = (e) => {
  e.preventDefault();
  if (!session || turn >= SCRIPT.length) return;
  lock(true);
  say("me", $("askInput").value);
  book(SCRIPT[turn++]).catch((err) => say("bot", `Something went wrong: ${err.message}`)).finally(next);
};

/** Shows the pairing offer in the setup card. */
function show(offerText) {
  const prefix = q.get("wallet");
  const dir = location.pathname.replace(/[^/]*$/, "");
  const link = prefix ? `${prefix}#${offerText}` : `${location.origin}${dir}wallet.html${routeQuery()}#${offerText}`;
  $("qr").innerHTML = qrSvg(link, "#1C1C1C", "#FFFFFF");
  $("qr").href = link;
  $("connectBtn").hidden = true;
  $("scan").hidden = false;
}

async function connect() {
  $("connectBtn").disabled = true;
  session = await pair(mailbox, "Travel assistant", MAX_ZAT, {
    ...page,
    confirm: (code) => { $("code").textContent = code.replace(/^(...)(...)$/, "$1 $2"); $("codeRow").hidden = false; },
  });
  $("scan").hidden = true;
  $("setupTitle").textContent = "Wallet connected ✓";
  $("setupNote").textContent = `The assistant can ask your wallet to pay, up to ${zec(MAX_ZAT)} ZEC at a time. You approve every payment on your phone. It holds no keys and no money.`;
  $("setup").classList.add("connected");
  say("bot", "Hi! Where are you going?");
  next();
}

/** Readies the next scripted question, or ends the conversation. */
function next() {
  if (turn < SCRIPT.length) {
    $("askInput").value = SCRIPT[turn].ask;
    lock(false);
  } else {
    $("askInput").value = "";
    say("bot", "That's everything for Friday. Have a good trip!");
  }
}

function lock(on) {
  $("askBtn").disabled = on;
  $("askInput").disabled = on;
}

/** Adds a chat bubble; returns it. */
function say(who, text) {
  const el = document.createElement("div");
  el.className = `msg ${who}`;
  el.textContent = text;
  $("chat").append(el);
  el.scrollIntoView({ block: "end" });
  return el;
}

async function book(s) {
  const offer = say("bot", s.found);
  offer.insertAdjacentHTML("beforeend", `<div class="room"><div><b></b><div class="soft" style="font-size:14px"></div></div><b class="price"></b></div>`);
  offer.querySelector("b").textContent = s.item;
  offer.querySelector(".soft").textContent = s.detail;
  offer.querySelector(".price").textContent = `${zec(s.zat)} ZEC`;
  say("bot", `I've asked your phone to pay ${zec(s.zat)} ZEC. Approve it there.`);
  const result = await pay(session, mailbox, [new Payee(payTo, s.zat, s.item)], page);
  const done = result.status === "broadcast"
    ? say("bot", `Paid ✓ ${s.booked}`)
    : result.status === "notBuilt"
      ? say("bot", "Your demo wallet approved it. Nothing was paid, so nothing is booked.")
      : result.status === "declined"
        ? say("bot", "You declined on your phone. Nothing was paid and nothing is booked.")
        : say("bot", `Your wallet says: ${result.status}. ${result.reason ?? ""} Nothing is booked yet.`);
  done.classList.add("answer");
  if (result.status === "broadcast") {
    const t = document.createElement("div");
    t.className = "txid";
    t.textContent = `Transaction ${hex(result.txid)}`;
    done.append(t);
  }
}
