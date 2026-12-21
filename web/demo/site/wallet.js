// The demo wallet: the wallet side, in a phone's browser tab. It pairs with
// the offer in the page's fragment, then shows each payment request for the
// person to approve or decline, each access request (docs/ACCESS.md) for
// them to choose what to share, and each sign-in. It answers address,
// history and "can you pay" queries for what was shared. It holds no
// spending key or funds; an approval is answered notBuilt, and its balance
// and history are pretend ones (web/demo/wallet).
import initWallet, { WalletPairing } from "./pkg/wallet/zeconnect_demo_wallet.js";
import initApp from "./pkg/web/zeconnect_web.js"; // mailbox.js seals each call with its OHTTP code
import { Mailbox } from "./pkg/web/mailbox.js";
import { now, sleep, retry, waitFor, zec, hex, unhex } from "./common.js";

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

/** Each access module (ACCESS §2.1) as one yes-or-no question. */
const QUESTIONS = {
  1: (app) => [`Can ${app} send you refunds?`, "It gets a private address that only it knows."],
  2: (app) => [`Let ${app} recognise you?`, "Next time it will know it's you. Other places can't tell it's the same you."],
  4: (app) => [`Show ${app} the payments you made there?`, "Nothing from anywhere else."],
  16: (app) => [`Show ${app} your payments since 1 January?`, "Amounts and dates of every payment this year. It can keep this list."],
  8: (app) => [`Let ${app} ask if you can afford something?`, "It only hears yes or no."],
};
/** 1 January of this year, local time, in Unix seconds: where a full history starts. */
const yearStart = () => BigInt(Math.floor(new Date(new Date().getFullYear(), 0, 1).getTime() / 1000));

/** This phone's pretend seed, kept across tabs: every sign-in comes from it. */
function seed() {
  let h = localStorage.getItem("zeconnect-demo-seed");
  if (!h || h.length !== 64) {
    h = hex(crypto.getRandomValues(new Uint8Array(32)));
    localStorage.setItem("zeconnect-demo-seed", h);
  }
  return unhex(h);
}

await Promise.all([initApp(), initWallet()]);
const offer = fragment();
if (!offer.startsWith("zeconnect1:")) {
  wait("Nothing to connect to", "Scan the code on the big screen to open this page.");
} else {
  try {
    $("nameTitle").textContent = `Connect to ${new WalletPairing(offer, now(), "Demo wallet").appName().toLowerCase()}`;
  } catch {
    // An expired or unreadable offer is reported when the person connects.
  }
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
  wait("Connecting…", "Finding the big screen");
  const pairing = new WalletPairing(offer, now(), name);
  const r = pairing.route();
  const mailbox = new Mailbox({ relay: r.relay, ohttpRelay: r.ohttpRelay, keysHash: r.keysHash });
  const m0 = await waitFor(mailbox, pairing.msg0Id(), now() + 60n);
  // Message 0 is gone once another phone took this seat, and after the code expired.
  if (!m0) return wait("This seat is taken or its code expired", "Scan the big screen again.");
  const m1 = pairing.onMsg0(m0, now());
  await retry(() => mailbox.put(m1.id, m1.frame));
  await retry(() => mailbox.delete(pairing.msg0Id()));
  wait("Connecting…", "Waiting for the big screen");
  const m2 = await waitFor(mailbox, pairing.msg2Id(), now() + 300n);
  if (!m2) return wait("The big screen did not answer", "Scan it again.");
  const code = pairing.onMsg2(m2, now());
  await retry(() => mailbox.delete(pairing.msg2Id()));
  const app = pairing.appName();
  $("appName").textContent = `${app.toLowerCase()}'s screen`;
  $("code").textContent = code;
  $("viewOnlyNote").hidden = !pairing.viewOnly();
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
  await serve({ session, mailbox, app: app.toLowerCase(), pairedAt: now(), answers: new Map(), live: true });
}

/** The connected screen: only a way to disconnect. */
function home(c) {
  wait(c.live ? `Connected to ${c.app}` : "Disconnected", c.live ? "Keep this tab open." : `${capital(c.app)} can no longer reach this wallet.`);
  $("disconnectBtn").hidden = !c.live;
  $("disconnectBtn").onclick = async () => {
    c.live = false;
    await send(c, c.session.revoke());
    home(c);
  };
}

const send = (c, out) => retry(() => c.mailbox.put(out.id, out.frame));

/** Answers everything the app sends until the session ends. */
async function serve(c) {
  home(c);
  while (c.live) {
    for (const id of c.session.pollIds(4n)) {
      const frame = await retry(() => c.mailbox.get(id));
      if (!frame || !c.live) continue;
      const ev = c.session.receive(id, frame);
      await retry(() => c.mailbox.delete(id));
      if (ev.reply) await send(c, ev.reply);
      await answer(c, ev);
    }
    await sleep(1000);
  }
}

async function answer(c, ev) {
  switch (ev.kind) {
    case "revoked":
      c.live = false;
      return home(c);
    case "paymentRequest": {
      const approved = await ask(c, ev);
      c.answers.set(hex(ev.requestId), approved);
      await send(c, c.session.sendResult(ev.requestId, approved));
      return wait(approved ? "Approved" : "Declined", approved
        ? "Nothing was really paid. A real wallet would now pay in one private transaction."
        : `Nothing was paid. ${capital(c.app)} now says Declined.`);
    }
    case "requestStatusQuery": {
      const approved = c.answers.get(hex(ev.requestId));
      if (approved === undefined) return; // not answered yet: the app asks again later
      return send(c, c.session.answerRequestStatus(ev.queryId, ev.requestId, approved));
    }
    case "accessRequest": {
      const [granted, since] = await choose(c, ev.modules);
      await send(c, c.session.grantAccess(ev.requestId, granted, since));
      return home(c);
    }
    case "addressQuery":
      return send(c, c.session.answerAddress(ev.queryId));
    case "signInRequest": {
      $("signinTitle").textContent = `Sign in to ${c.app}?`;
      $("signinOrigin").textContent = ev.origin;
      show("signin");
      const yes = await new Promise((done) => {
        $("signinBtn").onclick = () => done(true);
        $("signinNoBtn").onclick = () => done(false);
      });
      wait(yes ? "Signing in…" : "Not signed in");
      for (const out of c.session.answerSignIn(ev.queryId, yes, seed(), now())) await send(c, out);
      return home(c);
    }
    case "historyQuery":
      return send(c, c.session.answerHistory(ev.queryId, ev.full, c.pairedAt, now()));
    case "canPayQuery": {
      return send(c, c.session.answerCanPay(ev.queryId, ev.zat, now()).outgoing);
    }
  }
}

/** One yes-or-no question for each module asked for and not yet held; nothing is granted until the person says yes (ACCESS §2.2). */
async function choose(c, asked) {
  const held = c.session.granted();
  let picked = 0;
  for (const bit of [1, 2, 4, 16, 8].filter((b) => asked & b && !(held & b))) {
    const [question, note] = QUESTIONS[bit](c.app);
    $("accessTitle").textContent = question;
    $("accessNote").textContent = note;
    show("access");
    const yes = await new Promise((done) => {
      $("allowBtn").onclick = () => done(true);
      $("denyBtn").onclick = () => done(false);
    });
    if (yes) picked |= bit;
  }
  // fullHistory's start is chosen once: while it stays granted it does not change (ACCESS §2.2).
  const since = held & 16 ? c.session.since() : picked & 16 ? yearStart() : 0n;
  return [held | picked, since];
}

function ask(c, ev) {
  const total = ev.payments.reduce((t, p) => t + p.amountZat, 0n);
  $("askNote").textContent = `${ev.payments.length} ${ev.payments.length === 1 ? "payee" : "payees"}, paid together in one private transaction`;
  const rows = ev.payments.map((p) => {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<span style="font-weight:500"></span><span></span>`;
    row.firstChild.textContent = p.label ?? "Payee";
    row.lastChild.textContent = `${zec(p.amountZat)} ZEC`;
    return row;
  });
  const sum = document.createElement("div");
  sum.className = "row";
  sum.style.fontWeight = "500";
  sum.innerHTML = `<span>Total</span><span></span>`;
  sum.lastElementChild.textContent = `${zec(total)} ZEC`;
  $("payees").replaceChildren(...rows, sum);
  $("requestCode").textContent = c.session.requestCode(ev.requestId);
  show("approve");
  return new Promise((done) => {
    $("approveBtn").onclick = () => done(true);
    $("declineBtn").onclick = () => done(false);
  });
}
