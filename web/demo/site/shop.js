// A ticket shop that is paid by the person's own wallet over zeconnect: it
// pairs (the README's Usage block, pkg/usage.js), asks for one payment, and
// shows what the wallet answered. The query string names the payee
// (`payTo`, a shielded address) and the wallet's pairing link prefix
// (`wallet`, CONNECT §2.1); without them it pays a demo testnet address
// through the demo wallet of wallet.html, which sends nothing.
import init, { Payee } from "./pkg/web/zeconnect_web.js";
import { Mailbox } from "./pkg/web/mailbox.js";
import initWallet, { demoAddress, qrSvg } from "./pkg/wallet/zeconnect_demo_wallet.js";
import { pair, pay } from "./pkg/usage.js";
import { route, routeQuery, zec, hex } from "./common.js";

const PRICE_ZAT = 10_000n; // 0.0001 ZEC
const MAX_ZAT = 100_000n; // the most this shop may ever ask for in one request

const $ = (id) => document.getElementById(id);
const show = (id) => { for (const s of ["start", "scan", "check", "done"]) $(s).hidden = s !== id; };
const q = new URLSearchParams(location.search);

await Promise.all([init(), initWallet()]);
const payTo = q.get("payTo") ?? demoAddress(5);
$("price").textContent = `${zec(PRICE_ZAT)} ZEC`;
$("net").textContent = q.get("payTo") ? "Real Zcash" : "Demo wallet · no real money";
$("payBtn").onclick = () => buy().catch((e) => done("Something went wrong", e.message));

/** The wallet's pairing link for an offer: its own prefix, or the demo wallet of this site. */
function walletLink(offerText) {
  const prefix = q.get("wallet");
  if (prefix) return `${prefix}#${offerText}`;
  const dir = location.pathname.replace(/[^/]*$/, "");
  return `${location.origin}${dir}wallet.html${routeQuery()}#${offerText}`;
}

async function buy() {
  $("payBtn").disabled = true;
  const mailbox = new Mailbox(route());
  const page = {
    show: (offerText) => {
      const link = walletLink(offerText);
      $("qr").innerHTML = qrSvg(link, "#1C1C1C", "#FFFFFF");
      $("qr").href = link;
      show("scan");
    },
    confirm: (code) => {
      $("code").textContent = code.replace(/^(...)(...)$/, "$1 $2");
      show("check");
    },
    save: async () => {},
  };
  const session = await pair(mailbox, "Ticket shop", MAX_ZAT, page);
  const result = await pay(session, mailbox, [new Payee(payTo, PRICE_ZAT, "Concert ticket")], page);
  if (result.status === "broadcast") {
    done("Paid ✓", "Your ticket is booked. The shop learned it was paid, and nothing else.", `Transaction ${hex(result.txid)}`);
  } else if (result.status === "declined") {
    done("Not paid", "You declined on your phone. Nothing was paid.");
  } else if (result.status === "notBuilt") {
    done("Approved", "A demo wallet approved it. Nothing was paid.");
  } else {
    done("Not sure yet", `Your wallet says: ${result.status}. ${result.reason ?? ""}`);
  }
}

function done(title, note, txid = "") {
  $("doneTitle").textContent = title;
  $("doneNote").textContent = note;
  $("txid").textContent = txid;
  show("done");
}
