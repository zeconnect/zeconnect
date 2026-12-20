// The demo wallet: the wallet side, in a phone's browser tab. It pairs with
// the offer in the page's fragment, then shows each payment request for
// the person to approve or decline. It holds no keys or funds; an approval
// is answered notBuilt (web/demo/wallet).
import initWallet, { WalletPairing } from "./pkg/wallet/zeconnect_demo_wallet.js";
import initApp from "./pkg/web/zeconnect_web.js"; // mailbox.js seals each call with its OHTTP code
import { Mailbox } from "./pkg/web/mailbox.js";
import { now, sleep, retry, waitFor, zec } from "./common.js";

const $ = (id) => document.getElementById(id);
const show = (id) => {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== id;
};
const wait = (title, note = "") => {
  $("waitTitle").textContent = title;
  $("waitNote").textContent = note;
  show("wait");
};
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);

await Promise.all([initApp(), initWallet()]);
const offer = fragment();
if (!offer.startsWith("zeconnect1:")) {
  wait("No table found", "Scan the code on the big screen to open this page.");
} else {
  // On a phone the keyboard covers the button: its Enter key connects too.
  $("nameInput").onkeydown = (e) => { if (e.key === "Enter") $("nameBtn").click(); };
  $("nameBtn").onclick = () => {
    const name = $("nameInput").value.trim();
    if (!name) return;
    $("nameBtn").disabled = true;
    connect(name).catch((e) =>
      /Expired/.test(e.message)
        ? wait("This seat's code has expired", "Scan the big screen again.")
        : wait("Something went wrong", e.message));
  };
}

/** The offer text in the page's fragment; a fragment that is not valid percent-encoding is no offer. */
function fragment() {
  try {
    return decodeURIComponent(location.hash.slice(1));
  } catch {
    return "";
  }
}

async function connect(name) {
  wait("Connecting…", "Finding the table");
  const pairing = new WalletPairing(offer, now(), name);
  const r = pairing.route();
  const mailbox = new Mailbox({ relay: r.relay, ohttpRelay: r.ohttpRelay, keysHash: r.keysHash });
  const m0 = await waitFor(mailbox, pairing.msg0Id(), now() + 60n);
  // Message 0 is gone once another phone took this seat, and after the code expired.
  if (!m0) return wait("This seat is taken or its code expired", "Scan the big screen again.");
  const m1 = pairing.onMsg0(m0, now());
  await retry(() => mailbox.put(m1.id, m1.frame));
  await retry(() => mailbox.delete(pairing.msg0Id()));
  wait("Connecting…", "Waiting for the table");
  const m2 = await waitFor(mailbox, pairing.msg2Id(), now() + 300n);
  if (!m2) return wait("The table did not answer", "Scan the big screen again.");
  const code = pairing.onMsg2(m2, now());
  await retry(() => mailbox.delete(pairing.msg2Id()));
  const app = pairing.appName();
  $("appName").textContent = app.toLowerCase();
  $("code").textContent = code;
  show("confirm");
  const matched = await new Promise((done) => {
    $("matchBtn").onclick = () => done(true);
    $("differBtn").onclick = () => done(false);
  });
  if (!matched) {
    pairing.free();
    return wait("Not connected", "The codes differed, so this wallet dropped the connection.");
  }
  const session = pairing.takeSession();
  pairing.free();
  wait(`Seated at ${app.toLowerCase()}`, "Waiting for the bill");
  await serve(session, mailbox, app);
}

/** Answers each payment request; a rekey reply is sent. */
async function serve(session, mailbox, app) {
  for (;;) {
    for (const id of session.pollIds(4n)) {
      const frame = await retry(() => mailbox.get(id));
      if (!frame) continue;
      const ev = session.receive(id, frame);
      await retry(() => mailbox.delete(id));
      if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
      if (ev.kind === "revoked") return wait("Disconnected", `${capital(app.toLowerCase())} ended the connection.`);
      if (ev.kind !== "paymentRequest") continue;
      const approved = await ask(session, ev, app);
      const out = session.sendResult(ev.requestId, approved);
      await retry(() => mailbox.put(out.id, out.frame));
      wait(approved ? "Approved" : "Declined",
        approved
          ? "The table has your answer. A real wallet would now send one shielded transaction to all three."
          : "The table has your answer.");
    }
    await sleep(1000);
  }
}

function ask(session, ev, app) {
  const total = ev.payments.reduce((t, p) => t + p.amountZat, 0n);
  $("askApp").textContent = capital(app.toLowerCase());
  $("askNote").textContent = `${ev.payments.length} ${ev.payments.length === 1 ? "person" : "people"}, one shielded transaction`;
  const rows = ev.payments.map((p) => {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<div style="display:flex;flex-direction:column;gap:4px"><span style="font-weight:500"></span><span class="mono muted" style="font-size:12px"></span></div><span></span>`;
    row.querySelector("span").textContent = p.label ?? "Payee";
    row.querySelector(".mono").textContent = `${p.address.slice(0, 16)}… · shielded`;
    row.lastElementChild.textContent = `${zec(p.amountZat)} ZEC`;
    return row;
  });
  const sum = document.createElement("div");
  sum.className = "row";
  sum.style.fontWeight = "500";
  sum.innerHTML = `<span>Total</span><span></span>`;
  sum.lastElementChild.textContent = `${zec(total)} ZEC`;
  $("payees").replaceChildren(...rows, sum);
  $("reqCode").textContent = session.requestCode(ev.requestId);
  show("approve");
  return new Promise((done) => {
    $("approveBtn").onclick = () => done(true);
    $("declineBtn").onclick = () => done(false);
  });
}
