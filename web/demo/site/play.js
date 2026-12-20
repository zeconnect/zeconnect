// The playground: the visitor's code runs as a module in this page, with
// the README's Usage block as ./usage.js; an in-page demo wallet answers
// it over the real mailbox route.
import initWallet, { WalletPairing, demoAddress } from "./pkg/wallet/zeconnect_demo_wallet.js";
import initApp from "./pkg/web/zeconnect_web.js"; // mailbox.js seals each call with its OHTTP code
import { Mailbox } from "./pkg/web/mailbox.js";
import { route, routeQuery, now, sleep, retry, waitFor, zec } from "./common.js";

const $ = (id) => document.getElementById(id);
const EXAMPLE = `import init, { Payee } from "@zeconnect/web";
import { Mailbox } from "@zeconnect/web/mailbox";
import { pair, pay } from "./usage.js"; // the README's Usage block

await init();
const mailbox = new Mailbox(route);
const session = await pair(mailbox, "My Café", 50_000_000n, page);
const result = await pay(session, mailbox, [
  new Payee(kitchen, 12_000_000n, "Kitchen"),
  new Payee(waiter, 2_000_000n, "Tip"),
], page);
console.log(result.status, result.reason);
`;

await Promise.all([initApp(), initWallet()]);
$("code").value = EXAMPLE;
$("back").href = `index.html${routeQuery()}`;
Object.assign(globalThis, {
  route: route(),
  kitchen: demoAddress(1),
  waiter: demoAddress(2),
  page: {
    show: (offerText) => { wallet(offerText).catch((e) => body(text(`The wallet stopped: ${e.message}`))); },
    confirm: (code) => print(`paired · code ${code}`),
    save: async () => {},
  },
});
$("run").onclick = run;

function print(line, error = false) {
  const div = document.createElement("div");
  if (error) div.className = "err";
  div.textContent = `› ${line}`;
  $("out").classList.remove("muted");
  $("out").append(div);
}

/** Runs the editor's code as a module; a refusal it throws is printed. */
async function run() {
  $("run").disabled = true;
  $("out").replaceChildren();
  const usage = new URL("pkg/usage.js", location.href).href;
  const source = $("code").value.replaceAll('"./usage.js"', JSON.stringify(usage));
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  const log = console.log;
  console.log = (...a) => { log(...a); print(a.map(String).join(" ")); };
  try {
    await import(url);
    print("done");
  } catch (e) {
    print(e?.message ?? String(e), true);
  } finally {
    console.log = log;
    URL.revokeObjectURL(url);
    $("run").disabled = false;
  }
}

function text(t, cls = "soft") {
  const d = document.createElement("div");
  d.className = cls;
  d.style.textAlign = "center";
  d.textContent = t;
  return d;
}
const body = (...nodes) => $("wbody").replaceChildren(...nodes);
function button(label, primary) {
  const b = document.createElement("button");
  b.className = primary ? "primary" : "secondary";
  b.textContent = label;
  return b;
}
const choose = (yes, no) => new Promise((done) => { yes.onclick = () => done(true); no.onclick = () => done(false); });

/** The wallet side for one offer: pair, then answer each request. */
async function wallet(offerText) {
  body(text("Connecting…"));
  const p = new WalletPairing(offerText, now(), "Demo wallet");
  const r = p.route();
  const mailbox = new Mailbox({ relay: r.relay, ohttpRelay: r.ohttpRelay, keysHash: r.keysHash });
  const m0 = await waitFor(mailbox, p.msg0Id(), now() + 60n);
  if (!m0) return body(text("The offer expired"));
  const m1 = p.onMsg0(m0, now());
  await retry(() => mailbox.put(m1.id, m1.frame));
  await retry(() => mailbox.delete(p.msg0Id()));
  const m2 = await waitFor(mailbox, p.msg2Id(), now() + 300n);
  if (!m2) return body(text("The page did not answer"));
  const code = p.onMsg2(m2, now());
  await retry(() => mailbox.delete(p.msg2Id()));
  const app = p.appName();
  const [yes, no] = [button("The codes match", true), button("They differ", false)];
  body(text(`Connect to ${app}?`), text(code, "code"), yes, no);
  if (!(await choose(yes, no))) {
    p.free();
    return body(text("Not connected"));
  }
  const session = p.takeSession();
  p.free();
  body(text(`Connected to ${app}`));
  for (;;) {
    for (const id of session.pollIds(4n)) {
      const frame = await retry(() => mailbox.get(id));
      if (!frame) continue;
      const ev = session.receive(id, frame);
      await retry(() => mailbox.delete(id));
      if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
      if (ev.kind !== "paymentRequest") continue;
      const rows = ev.payments.map((pm) => {
        const row = document.createElement("div");
        row.className = "row";
        row.innerHTML = "<span></span><span></span>";
        row.firstChild.textContent = pm.label ?? "Payee";
        row.lastChild.textContent = `${zec(pm.amountZat)} ZEC`;
        return row;
      });
      const [ok, decline] = [button("Approve and pay", true), button("Decline", false)];
      body(text(`${app} asks you to pay`), ...rows, ok, decline);
      const approved = await choose(ok, decline);
      const out = session.sendResult(ev.requestId, approved);
      await retry(() => mailbox.put(out.id, out.frame));
      body(text(approved ? "Approved · nothing sent (demo)" : "Declined"));
    }
    await sleep(1000);
  }
}
