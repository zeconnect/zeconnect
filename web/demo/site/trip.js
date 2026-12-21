// A travel assistant that books a room and has the person's own wallet pay
// for it over zeconnect: the assistant pairs once (the README's Usage block,
// pkg/usage.js), asks for one payment, and books only when the wallet answers
// that it was sent. The assistant is scripted. The query string names the
// payee (`payTo`, a shielded address) and the wallet's pairing link prefix
// (`wallet`, CONNECT §2.1); without them it pays a demo testnet address
// through the demo wallet of wallet.html, which sends nothing.
import init, { Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { pair, pay } from "./pkg/usage.js";
import { route, routeQuery, zec, hex } from "./common.js";

const PRICE_ZAT = 8_000_000n; // 0.08 ZEC: one night, about $52 at $654 a ZEC
const MAX_ZAT = 10_000_000n; // 0.1 ZEC: the most the assistant may ever ask for in one request

const $ = (id) => document.getElementById(id);
const q = new URLSearchParams(location.search);

await Promise.all([init(), initWallet()]);
const payTo = q.get("payTo") ?? demoAddress(6);
$("net").textContent = q.get("payTo") ? "Real Zcash" : "Demo wallet · no real money";
say("bot", "Hi! Where are you going?");
$("ask").onsubmit = (e) => {
  e.preventDefault();
  $("askBtn").disabled = true;
  $("askInput").disabled = true;
  say("me", $("askInput").value);
  book().catch((err) => say("bot", `Something went wrong: ${err.message}`));
};

/** Adds a chat bubble; returns it. */
function say(who, text) {
  const el = document.createElement("div");
  el.className = `msg ${who}`;
  el.textContent = text;
  $("chat").append(el);
  el.scrollIntoView({ block: "end" });
  return el;
}

/** The wallet's pairing link for an offer: its own prefix, or the demo wallet of this site. */
function walletLink(offerText) {
  const prefix = q.get("wallet");
  if (prefix) return `${prefix}#${offerText}`;
  const dir = location.pathname.replace(/[^/]*$/, "");
  return `${location.origin}${dir}wallet.html${routeQuery()}#${offerText}`;
}

async function book() {
  const room = say("bot", "I found a room:");
  room.id = "room";
  room.insertAdjacentHTML("beforeend", `<div class="room"><div><b></b><div class="soft" style="font-size:14px">Lisbon · Friday, one night · double room</div></div><b class="price"></b></div>`);
  room.querySelector("b").textContent = "Guesthouse in Alfama";
  room.querySelector(".price").textContent = `${zec(PRICE_ZAT)} ZEC`;

  const mailbox = new Mailbox(route());
  let connect;
  const page = {
    show: (offerText) => {
      connect = say("bot", "To pay, connect your Zcash wallet once. Scan this with it:");
      connect.id = "connect";
      const link = walletLink(offerText);
      const a = document.createElement("a");
      a.className = "qr";
      a.id = "qr";
      a.href = link;
      a.setAttribute("aria-label", "Open your wallet");
      a.innerHTML = qrSvg(link, "#1C1C1C", "#FFFFFF");
      connect.append(a);
    },
    confirm: (code) => {
      const m = say("bot", "Your phone should show this same code:");
      m.id = "check";
      const c = document.createElement("div");
      c.className = "code";
      c.id = "code";
      c.textContent = code.replace(/^(...)(...)$/, "$1 $2");
      m.append(c);
    },
    save: async () => {},
  };
  const session = await pair(mailbox, "Travel assistant", MAX_ZAT, page);
  connect.querySelector(".qr")?.remove();
  say("bot", `Connected. I’ve asked your phone to pay ${zec(PRICE_ZAT)} ZEC for the room. Approve it there.`).id = "asked";
  const result = await pay(session, mailbox, [new Payee(payTo, PRICE_ZAT, "Guesthouse in Alfama, Friday")], page);
  const done = result.status === "broadcast"
    ? say("bot", `Paid ✓ Your room is booked for Friday. Confirmation LX-${hex(result.txid).slice(0, 4).toUpperCase()}.`)
    : result.status === "notBuilt"
      ? say("bot", "Your demo wallet approved it. Nothing was paid, so nothing is booked.")
      : result.status === "declined"
        ? say("bot", "You declined on your phone. Nothing was paid and nothing is booked.")
        : say("bot", `Your wallet says: ${result.status}. ${result.reason ?? ""} Nothing is booked yet.`);
  done.id = "done";
  if (result.status === "broadcast") {
    const t = document.createElement("div");
    t.className = "txid";
    t.textContent = `Transaction ${hex(result.txid)}`;
    done.append(t);
  }
}
