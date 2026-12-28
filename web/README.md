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
It is not on npm yet: run `tools/build.sh`, then `npm pack` in `pkg/`, and
install the tarball. The binding's types use
`Symbol.dispose`: TypeScript needs `lib` `esnext` (or `esnext.disposable`).

The page calls only the relay, across origins. The relay answers CORS
preflights and sends `Access-Control-Allow-Origin: *`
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
| `pairing.onMsg1(id, frame, now)` | `{walletName, network, multiRecipient, nu63, queries, maxPayments, access, viewOnly, lifecycle, confirmationCode, msg2}` |
| `pairing.takeSession()` | the `Session`, once |
| `new Payee(address, amountZat, label?)` | one payee |
| `session.lifecycle()`, `session.walletConfirmed()` | whether the wallet declared `lifecycle`, and whether a frame from it has opened, which shows the person confirmed the pairing there |
| `session.requestPayment([payee, …], expires?)` | `{id, outgoing}`: every payee in one transaction; `expires` exactly when the wallet declared `lifecycle` |
| `session.withdrawRequest(requestId)` | a frame `{id, frame}` to PUT that takes back a request without a result; only when the wallet declared `lifecycle` |
| `session.queryRequestStatus(requestId)` | `{id, outgoing}`; only when the wallet declared `queries` |
| `session.pollIds(window)` | ids to GET for the wallet's frames |
| `session.pollLists(window)` | the same ids as `{current, previous, stored}`: the next ones of each epoch, and those of skipped frames, worth a read once a minute |
| `session.receive(id, frame)` | an event: `{kind, requestId, queryId, status, txid, height, reason, epoch, reply}` |
| `session.requestCode(requestId)` | the code the wallet also shows for that request |
| `session.toBytes()`, `Session.fromBytes(bytes)` | every session secret, to store and restore |
| `session.requestAccess(modules)` | `{id, outgoing}`: asks for access modules; only when the wallet declared `access` |
| `session.grantedModules()`, `session.supportedModules()`, `session.viewOnly()` | the modules held, the wallet's modules, and whether payments are off |
| `session.queryAddress()` | `{id, outgoing}`; needs `address` granted |
| `session.requestSignIn(origin, nonce, issuedAt, expires, algs)` | `{id, outgoing}`; needs `signIn` granted |
| `session.queryHistory(cursor)` | `{id, outgoing}`; `cursor` `0n` for the newest page; needs `appHistory` or `fullHistory` |
| `session.rekeyDue(now)`, `session.startRekey(now)`, `session.revoke()` | rekey (§5.3) and revoke (§5.4) |
| `session.acceptRevoke()` | ends the session after `revokeBehind` |
| `session.isRevoked()` | whether either side's Revoke ended it |
| `new Mailbox({relay, ohttpRelay, keysHash}, {ohttpRelay})`, the second your own relay (optional) | `put(id, frame)`, `get(id)` (null when empty), `delete(id)` |
| `devRelay()` | true in a build that accepts `http://` relays; a deployed page must refuse it |

`kind` is `paymentResult` (`status`: `broadcast`, `declined`, `notBuilt`,
`builtUnsent`), `requestStatus` (the same, or `mined`, `expired`,
`unknown`, `waiting`), `pairingConfirmed`, `rekeyed`, `revokeBehind`,
`revoked` or `ignored`, or one of the access module answers below. `txid` is in explorer byte
order. The route is the mailbox operator's: its directory URL, its
Oblivious HTTP relay, and the 32-byte hash its gateway prints at start.

## Usage

Pair, ask for one payment, and ask later what became of it. `page.show`
displays the offer, `page.confirm` the confirmation code the wallet also
shows, `page.sent` is given the id of each request once it is sent, and
`page.save` stores the session and `page.load` returns what was stored; a
frame is sent only after the change that sealed it is stored (CONNECT §3).
A mailbox call that got no answer is made again (`retry`): on a phone the
browser pauses the page while the wallet is open, and every mailbox
operation is safe to repeat (§3). A redirect, or an error page in place of
the gateway's key configuration, is no answer either.

One origin runs at most one live session at a time. Two tabs that run the
same stored session seal different frames under one key and nonce and PUT
them at one mailbox id (CONNECT §3), which breaks the encryption of both.
`pair` and `restore` therefore first take a lock of the origin
([Web Locks](https://www.w3.org/TR/web-locks/)), which the browser keeps for
the tab until it closes or leaves the page, and `restore` reads the stored
session (`page.load`) only then. In a second tab both throw
`already open in another tab`, with nothing read, sealed or sent: the page
shows that, and the person goes on in the first tab, or closes it and
reloads the second. Every page and worker of the origin that uses a session
takes the same lock. Within the tab the page keeps one `Session` object: it
calls `restore` once, when it loads, and `pair` only when there is no
session or to replace the one it has.

`web/e2e` runs this block as it stands in a browser against a local mailbox
and relay, with the wallet side played by the core, and in a second tab.

```js
import init, { AppPairing, Session } from "@zeconnect/web";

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

// This tab alone runs the origin's session: it holds the lock until it
// closes or leaves the page. Throws while another tab holds it.
let held = null;
function onlyTab() {
  held ??= new Promise((resolve, reject) => {
    const hold = (lock) => {
      if (!lock) throw new Error("already open in another tab");
      resolve();
      return new Promise(() => {});
    };
    navigator.locks.request("zeconnect", { ifAvailable: true }, hold).catch(reject);
  });
  return held.catch((e) => {
    held = null;
    throw e;
  });
}

// The stored session, or null. It is read under the lock: what another tab
// saved before it closed is then the newest state.
export async function restore(page) {
  await onlyTab();
  const bytes = await page.load();
  return bytes ? Session.fromBytes(bytes) : null;
}

export async function pair(mailbox, appName, maxZat, page) {
  await onlyTab();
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

// What the wallet left at `id`, or null.
async function take(session, mailbox, id, page) {
  return open(session, mailbox, id, await retry(() => mailbox.get(id)), page);
}

// The event of the frame fetched from `id`, if any; a rekey reply is sent.
async function open(session, mailbox, id, frame, page) {
  if (!frame) return null;
  const ev = session.receive(id, frame);
  if (ev.kind === "revokeBehind") return ev; // still unread
  await page.save(session.toBytes());
  await retry(() => mailbox.delete(id));
  if (ev.reply) await retry(() => mailbox.put(ev.reply.id, ev.reply.frame));
  return ev;
}

// Events read while a session ended, not returned yet.
const unread = new WeakMap();

// The wallet revoked, and frames it sent before may be unread: they are
// read, then the session ends (CONNECT §5.4).
async function end(session, mailbox, revokeId, page) {
  const events = [];
  for (let found = true; found; ) {
    found = false;
    const { current, stored } = session.pollLists(65n);
    const ids = [...current, ...stored].filter((id) => String(id) !== String(revokeId));
    const frames = await Promise.all(ids.map((id) => retry(() => mailbox.get(id))));
    for (const [k, id] of ids.entries()) {
      const ev = await open(session, mailbox, id, frames[k], page);
      if (!ev) continue;
      events.push(ev);
      found = true;
    }
  }
  unread.set(session, events);
  session.acceptRevoke();
  await page.save(session.toBytes());
  await retry(() => mailbox.delete(revokeId));
}

// The next event from the wallet.
async function next(session, mailbox, page) {
  for (;;) {
    const ev = unread.get(session)?.shift();
    if (ev) return ev;
    if (session.isRevoked()) throw new Error("the wallet revoked the session");
    const { stored, previous, current } = session.pollLists(4n);
    for (const id of [...stored, ...previous, ...current]) {
      const ev = await take(session, mailbox, id, page);
      if (!ev) continue;
      if (ev.kind !== "revokeBehind" && ev.kind !== "revoked") return ev;
      if (ev.kind === "revokeBehind") await end(session, mailbox, id, page);
      break;
    }
    if (!session.isRevoked()) await sleep(1000);
  }
}

export async function pay(session, mailbox, payees, page) {
  // The person confirms the pairing on the wallet too, and it says so.
  while (session.lifecycle() && !session.walletConfirmed()) await next(session, mailbox, page);
  const expires = session.lifecycle() ? now() + 900n : undefined; // 15 minutes
  const sent = session.requestPayment(payees, expires);
  await page.save(session.toBytes());
  await retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));
  await page.sent(sent.id);
  for (;;) {
    const ev = await next(session, mailbox, page);
    if (ev.kind === "paymentResult" && same(ev.requestId, sent.id)) return ev;
  }
}

// Takes a request back; `pay` still returns what became of it.
export async function withdraw(session, mailbox, requestId, page) {
  const out = session.withdrawRequest(requestId);
  await page.save(session.toBytes());
  await retry(() => mailbox.put(out.id, out.frame));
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
let session = await restore(page); // null when none is stored
if (!session || session.isRevoked()) session = await pair(mailbox, "Example Shop", 50_000_000n, page);
const result = await pay(session, mailbox, [new Payee(address, 10_000n, "Order 17")], page);
// result.status === "broadcast": result.txid is the transaction
```

A wallet that declared `lifecycle` (CONNECT §6.7) says when the person has
confirmed the pairing on it; until then the page shows that it has not and
sends no request. It takes an end time with each request, and
`withdrawRequest` takes one back. Neither ends a request: the end is judged
by the wallet's clock, and a withdrawal can cross the person's approval. The
page neither records a request as unpaid nor asks for the payment again until
its result, or a status answer, is `declined`, `notBuilt`, `expired` or
`unknown`. `broadcast` for a withdrawn request means it was paid. To a wallet
without `lifecycle` a request has no end time and cannot be taken back, and
`expires` is left out.

A page that stays open reads less often than the block above while no answer
is likely: the next id of each epoch, those in `stored` once a minute, and
65 ahead when it starts and every 30 minutes (CONNECT §5.2).

## Access modules: explorers, dapps, sign-in

A page that only reads, such as an explorer, pairs with `maxZat` `0n`: a
view-only pairing ([docs/ACCESS.md](https://github.com/zeconnect/zeconnect/blob/main/docs/ACCESS.md) §3).
Only a wallet whose `onMsg1` would report `viewOnly` completes it; any
other throws `AccessUnsupported`, and no payment request crosses the
session. Any page, paying or not, asks for modules once paired, when the
wallet reports `access`:

| Bit | Module | What the page gets |
|---|---|---|
| `1` | `address` | `queryAddress()` → `kind` `address`: `address`, a unified address with an Orchard receiver and no transparent one |
| `2` | `signIn` | `requestSignIn(…)` → `signInPending` per part, then `signIn`: `status` `signed` (`alg`, `publicKey`, `signature`, checked), `declined` or `noAcceptedAlgorithm` |
| `4` | `appHistory` | `queryHistory(cursor)` → `history`: `read`, `since`, `next`, `entries` (`txid`, `state`, `height`, `time`, `inZat`, `outZat`), transactions of this session only |
| `16` | `fullHistory` | `queryHistory(cursor)` over the account from the grant's `since` |

`requestAccess(bits)` is answered by `kind` `accessGrant`: `modules`
(the whole set now held), `supported` and `since`. The person may grant
less than asked, and the wallet may narrow the set later: an
`accessGrant` whose `requestId` is all zero. A query for a module not
held throws `Access("module not granted")`.

A sign-in names the page's `origin` (`https://host[:port]`), a 32-byte
`nonce` from the server that checks it, a validity of at most 24 hours,
and the algorithm ids the server accepts, preferred first: `1`
ML-DSA-44, `2` ML-DSA-65, `3` ML-DSA-87. The key is the wallet's for that
origin and account only (ACCESS §5.2), so two sites cannot link the
same person by key. The binding checks the signature before reporting
`signed`; the server checks it again against the statement of ACCESS
§5.3.

`web/e2e` runs this block after the Usage block, whose functions it
calls, with `mailbox` and `page` the page's own, against the core's
wallet side.

```js
export async function ask(session, mailbox, sent, kind, page) {
  await page.save(session.toBytes());
  await retry(() => mailbox.put(sent.outgoing.id, sent.outgoing.frame));
  for (;;) {
    const ev = await next(session, mailbox, page);
    if (ev.kind === kind && same(ev.kind === "accessGrant" ? ev.requestId : ev.queryId, sent.id)) return ev;
  }
}

// An explorer: view-only, then the address and the newest page of history.
const view = await pair(mailbox, "Example Explorer", 0n, page);
const grant = await ask(view, mailbox, view.requestAccess(1 | 4), "accessGrant", page);
if (grant.modules & 1) console.log((await ask(view, mailbox, view.queryAddress(), "address", page)).address);
if (grant.modules & 4) {
  const h = await ask(view, mailbox, view.queryHistory(0n), "history", page);
  for (const e of h.entries) console.log(e.txid, e.state, e.inZat, e.outZat);
}
```

## On a phone

On an iPhone the page opens the wallet with the wallet's pairing link,
`link_prefix#offer` (CONNECT §2.1, iOS). The person compares the code and
approves in the wallet, then returns to the browser by the back link iOS
shows in the status bar. A web page has no app link the system delivers
to it alone, so it cannot take the pairing of CONNECT §2.2 and always
shows the code.

On Android the same link opens the wallet only when Android has verified
the wallet's link host (its `assetlinks.json` names the installed app's
signing key); otherwise the browser loads the host's web page. Chrome
pauses the page while the wallet is in front and its mailbox calls fail,
so the wallet waits for message 2: the person returns to the browser, the
page finishes the pairing, and the wallet then shows the code to compare.
A page can show the offer as a QR code instead.

A pairing in progress lives only in the page's memory: `AppPairing` has no
saved form. If Android stops the browser while the wallet is in front, the
page loads afresh when the person returns, with a new offer, and the wallet
waits for a message 2 that never comes. The person pairs again from the new
offer. A paired session survives it when the page saved `Session.toBytes()`,
as `pair` above does through `page.save`.

While the wallet is in front, the browser may pause the page: a mailbox
call then gets no answer and is made again (Usage). A stored session
(`restore`) carries on after the page is reloaded. A pairing
still in progress is not stored: reloaded before `takeSession`, the page
pairs again with a new offer.

## Tests

- `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
  WASM_BINDGEN_USE_BROWSER=1 cargo test --target wasm32-unknown-unknown`:
  `tests/app.rs` in a headless browser, against the core's wallet side.
- `tools/types-test.sh`: `tests/types/consumer.ts` type-checks against
  the packed package, and `tests/types/refused.ts` does not.
- `tools/e2e.sh`: the Usage block above, then the access modules block,
  in headless Chrome, loaded from the packed package, through a
  local mailbox and relay on other origins; a second tab is refused the
  session while the first runs it, and gets it once the first is closed.
