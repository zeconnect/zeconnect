# zeconnect for web pages

The app side of zeconnect ([docs/CONNECT.md](https://github.com/zeconnect/zeconnect/blob/main/docs/CONNECT.md)) as
WebAssembly: a web page pairs with a Zcash wallet, asks it for payments,
and reads the results. The wallet builds, signs and broadcasts; the page
holds no spending key. The wallet side is not in this package.

- `src/lib.rs`: the binding (wasm-bindgen). It does no I/O.
- `js/mailbox.js`: the page's mailbox client (`fetch`, CONNECT §3.1).
- `tools/build.sh [OUT_DIR [cargo args]]`: builds the npm package
  `@zeconnect/web` in `pkg/`: `zeconnect_web.js`, `zeconnect_web_bg.wasm`,
  `mailbox.js`, their TypeScript types and `package.json`. It needs the
  `wasm32-unknown-unknown` target and `wasm-bindgen-cli` at the version of
  `wasm-bindgen` in `Cargo.lock`.

The package has two entry points: `@zeconnect/web` (the binding) and
`@zeconnect/web/mailbox` (the mailbox client). They are ES modules for
the browser; the binding loads `zeconnect_web_bg.wasm` from beside
itself, so a bundler or server must serve that file with the module.
`npm pack` in `pkg/` makes the tarball. The binding's types use
`Symbol.dispose`: TypeScript needs `lib` `esnext` (or `esnext.disposable`).

The page reaches the mailbox and the relay across origins: both answer
CORS preflights and send `Access-Control-Allow-Origin: *`
(`mailbox/src/http.rs`). What a web app is trusted with is in
[SECURITY.md](https://github.com/zeconnect/zeconnect/blob/main/SECURITY.md#web-apps).

## API

All bytes are `Uint8Array`, amounts and Unix seconds `BigInt`. A refusal
throws an `Error` whose message names the core's error, for example
`NotShielded` or `State("pairing not complete")`.

| Call | Returns |
|---|---|
| `new AppPairing(relay, ohttpRelay, keysHash, appName, maxZat, now, ttlSecs)` | a pairing; `ttlSecs` 1..=300 |
| `pairing.msg0()` | `{id, frame}` to PUT before the offer is shown |
| `pairing.offerText()` | the `zeconnect1:` offer, for a QR code or a link |
| `pairing.msg1Id()` | the id to GET until message 1 is there |
| `pairing.onMsg1(id, frame, now)` | `{walletName, network, multiRecipient, nu63, queries, maxPayments, confirmationCode, msg2}` |
| `pairing.takeSession()` | the `Session`, once |
| `new Payee(address, amountZat, label?)` | one payee |
| `session.requestPayment([payee, …])` | `{id, outgoing}`: every payee in one transaction |
| `session.queryRequestStatus(requestId)` | `{id, outgoing}`; only when the wallet declared `queries` |
| `session.pollIds(window)` | ids to GET for the wallet's frames |
| `session.receive(id, frame)` | an event: `{kind, requestId, queryId, status, txid, height, reason, epoch, reply}` |
| `session.requestCode(requestId)` | the code the wallet also shows for that request |
| `session.toBytes()`, `Session.fromBytes(bytes)` | every session secret, to store and restore |
| `session.rekeyDue(now)`, `session.startRekey(now)`, `session.revoke()` | rekey (§5.3) and revoke (§5.4) |
| `new Mailbox({relay, ohttpRelay, keysHash})` | `put(id, frame)`, `get(id)` (null when empty), `delete(id)` |
| `devRelay()` | true in a build that accepts `http://` relays; a deployed page refuses it |

`kind` is `paymentResult` (`status`: `broadcast`, `declined`, `notBuilt`,
`builtUnsent`), `requestStatus` (the same, or `mined`, `expired`,
`unknown`), `rekeyed`, `revoked` or `ignored`. `txid` is in explorer byte
order. The route is the mailbox operator's: its directory URL, its
Oblivious HTTP relay, and the 32-byte hash its gateway prints at start.

## Usage

Pair, ask for one payment, and ask later what became of it. `page.show`
displays the offer, `page.confirm` the confirmation code the wallet also
shows, and `page.save` stores the session; a frame is sent only after the
change that sealed it is stored (CONNECT §3). A mailbox call that got no
answer is made again (`retry`): on a phone the browser pauses the page
while the wallet is open, and every mailbox operation is safe to repeat
(§3). `web/e2e` runs this block
as it stands in a browser against a local mailbox and relay, with the
wallet side played by the core.

```js
import init, { AppPairing } from "@zeconnect/web";

await init();
const now = () => BigInt(Math.floor(Date.now() / 1000));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// A mailbox call that got no answer is made again.
async function retry(call) {
  for (;;) {
    try {
      return await call();
    } catch (e) {
      if (!e.retry) throw e;
      await sleep(1000);
    }
  }
}

export async function pair(mailbox, appName, maxZat, page) {
  const route = mailbox.route;
  const pairing = new AppPairing(route.relay, route.ohttpRelay, route.keysHash, appName, maxZat, now(), 300n);
  const m0 = pairing.msg0();
  await retry(() => mailbox.put(m0.id, m0.frame));
  page.show(pairing.offerText());
  const id = pairing.msg1Id();
  let frame;
  while (!(frame = await retry(() => mailbox.get(id)))) await sleep(1000);
  const paired = pairing.onMsg1(id, frame, now());
  const session = pairing.takeSession();
  await page.save(session.toBytes());
  await retry(() => mailbox.put(paired.msg2.id, paired.msg2.frame));
  await retry(() => mailbox.delete(id));
  page.confirm(paired.confirmationCode);
  return session;
}

// The next event from the wallet; a rekey reply is sent.
async function next(session, mailbox, page) {
  for (;;) {
    for (const id of session.pollIds(4n)) {
      const frame = await retry(() => mailbox.get(id));
      if (!frame) continue;
      const ev = session.receive(id, frame);
      await page.save(session.toBytes());
      await retry(() => mailbox.delete(id));
      if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
      if (ev.kind === "revoked") throw new Error("the wallet revoked the session");
      return ev;
    }
    await sleep(1000);
  }
}

export async function pay(session, mailbox, payees, page) {
  const sent = session.requestPayment(payees);
  await page.save(session.toBytes());
  await retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));
  for (;;) {
    const ev = await next(session, mailbox, page);
    if (ev.kind === "paymentResult" && same(ev.requestId, sent.id)) return ev;
  }
}

export async function status(session, mailbox, requestId, page) {
  const sent = session.queryRequestStatus(requestId);
  await page.save(session.toBytes());
  await retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));
  for (;;) {
    const ev = await next(session, mailbox, page);
    if (ev.kind === "requestStatus" && same(ev.queryId, sent.id)) return ev;
  }
}
```

A page calls it as:

```js
import { Payee } from "@zeconnect/web";
import { Mailbox } from "@zeconnect/web/mailbox";

const mailbox = new Mailbox(route); // one per route: it fetches the gateway's keys once
const session = await pair(mailbox, "Example Shop", 50_000_000n, page);
const result = await pay(session, mailbox, [new Payee(address, 10_000n, "Order 17")], page);
// result.status === "broadcast": result.txid is the transaction
```

## On a phone

On an iPhone the page opens the wallet with the wallet's pairing link,
`link_prefix#offer` (CONNECT §2.1, iOS). The person compares the code and
approves in the wallet, then returns to the browser by the back link iOS
shows in the status bar. A web page has no app link the system delivers
to it alone, so it cannot take the pairing of CONNECT §2.2 and always
shows the code. Opening the wallet from an Android browser is untested;
the page can show the offer as a QR code instead.

While the wallet is in front, the browser may pause the page: a mailbox
call then gets no answer and is made again (Usage). A session restored
with `Session.fromBytes` carries on after the page is reloaded. A pairing
still in progress is not stored: reloaded before `takeSession`, the page
pairs again with a new offer.

## Tests

- `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
  WASM_BINDGEN_USE_BROWSER=1 cargo test --target wasm32-unknown-unknown`:
  `tests/app.rs` in a headless browser, against the core's wallet side.
- `tools/types-test.sh`: `tests/types/consumer.ts` type-checks against
  the packed package, and `tests/types/refused.ts` does not.
- `tools/e2e.sh`: the Usage block above in headless Chrome, loaded from
  the packed package, through a
  local mailbox and relay on other origins.
