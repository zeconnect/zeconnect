# zeconnect for web pages

`@zeconnect/web` connects a web page, such as a shop or a block explorer, to a Zcash
wallet. The page can ask for a payment, an address, a sign-in or a view of
transactions. The person approves in the wallet, and the wallet builds and sends each
payment. The page never gets a spending key or a viewing key.

This package is only the app side, as WebAssembly. A § below is a section of
[CONNECT](https://github.com/zeconnect/zeconnect/blob/main/docs/CONNECT.md), the protocol.

## Install

The package is not on npm yet. Build it, then install the tarball:

```sh
tools/build.sh        # or: tools/build.sh [OUT_DIR [cargo args]]
(cd pkg && npm pack)
```

- Needed: the `wasm32-unknown-unknown` target, and `wasm-bindgen-cli` at the version
  of `wasm-bindgen` in `Cargo.lock`.
- The package holds ES modules for the browser. Serve `zeconnect_web_bg.wasm` beside
  `zeconnect_web.js`.
- TypeScript needs `lib` `esnext` (or `esnext.disposable`).

## Quick start

1. Save the code under [Usage](#usage) as a module. Import `restore`, `pair` and
   `pay` from it.
2. Get the `route` from the mailbox operator: `{relay, ohttpRelay, keysHash}`. That
   is the mailbox's URL, its Oblivious HTTP relay's URL, and the 32-byte hash the
   mailbox prints at start.
3. Write a `page` object with these functions:
   - `show(offer)`: show the offer as a QR code or a link.
   - `confirm(code)`: show the code. The person checks that the wallet shows the same.
   - `save(bytes)`: store the session. Return once it is stored.
   - `load()`: return the stored bytes, or null.
   - `sent(id)`: keep the id of a request that was sent.
4. Pair and ask for a payment:

```js
import { Payee } from "@zeconnect/web";
import { Mailbox } from "@zeconnect/web/mailbox";

const mailbox = new Mailbox(route); // one per route: it fetches the gateway's keys once
let session = await restore(page); // null when none is stored
if (!session || session.isRevoked()) session = await pair(mailbox, "Example Shop", 50_000_000n, page);
const result = await pay(session, mailbox, [new Payee(address, 10_000n, "Order 17")], page);
// result.status === "broadcast": result.txid is the transaction
```

## What your page must do

The Usage code does the first three. Keep them if you change it.

- **Save, then send.** Store the changed session before you send its frame (§3).
- **Use one tab.** Two tabs running one session break its encryption (§3). The code
  takes a [Web Lock](https://www.w3.org/TR/web-locks/) named `zeconnect`. Every page
  and worker of your origin that uses a session must take it too.
- **Wait for the wallet.** A wallet that declared `lifecycle` (§6.7) reports when the
  person has confirmed the pairing on it. Send no request before that.

You do the rest:

- **Tell the person** when the wallet has not confirmed yet, and when a second tab gets
  the error `already open in another tab`.
- **Keep one `Session` object.** Call `restore` once, when the page loads. Call `pair`
  only when there is no session, or to replace it.
- **Do not ask for a payment twice.** Ask again, or call a request unpaid, only when
  its result or status is `declined`, `notBuilt`, `expired` or `unknown`. A request
  that you withdrew, or whose end time has passed, may still be paid.
- **Rekey.** When `rekeyDue(now)` is true, call `startRekey(now)`, save, and send the
  frame (§5.3).
- **Refuse a development build.** A deployed page must stop if `devRelay()` is true.
- **Protect the page.** Any script on your site can read the session's keys. Follow
  [SECURITY.md](https://github.com/zeconnect/zeconnect/blob/main/SECURITY.md#web-apps).

## Usage

The code repeats a mailbox call that got no answer. That is always safe (§3).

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

While no answer is likely, poll less (§5.2): the next id of each epoch, the `stored`
ids once a minute, and 65 ids ahead at start and every 30 minutes.

## API

Bytes are `Uint8Array`. Amounts (zatoshi) and times (Unix seconds) are `BigInt`. A
refused call throws an `Error` that names the reason, for example `NotShielded`.
A frame is `{id, frame}`, to `put` in the mailbox. A call marked \* returns
`{id, outgoing}`: its id and its frame.

| Call | What it does |
|---|---|
| `new AppPairing(relay, ohttpRelay, keysHash, appName, maxZat, now, ttlSecs)` | starts a pairing; `maxZat` is the most one request may ask for, `ttlSecs` is 1..=300 |
| `pairing.msg0()` | the frame to `put` before you show the offer |
| `pairing.offerText()` | the `zeconnect1:` offer |
| `pairing.msg1Id()` | the id to `get` until message 1 is there |
| `pairing.onMsg1(id, frame, now)` | `{walletName, network, multiRecipient, nu63, queries, maxPayments, access, viewOnly, lifecycle, confirmationCode, msg2}`; `msg2` is a frame |
| `pairing.takeSession()` | the `Session`, once |
| `session.toBytes()`, `Session.fromBytes(bytes)` | save and restore every session secret |
| `session.lifecycle()`, `session.walletConfirmed()` | whether the wallet declared `lifecycle`; whether a frame from it has opened, so the person confirmed there |
| `new Payee(address, amountZat, label?, transparent?)` | one payee. The address is a unified address with an Orchard receiver. With `transparent` true it can also be a transparent address, and that payment is public on the chain. |
| `session.requestPayment([payee, …], expires?)` \* | pays every payee in one transaction; give `expires` exactly when the wallet declared `lifecycle` |
| `session.requestCode(requestId)` | the code the wallet also shows for that request |
| `session.withdrawRequest(requestId)` | the frame that takes back a request without a result; needs `lifecycle` |
| `session.queryRequestStatus(requestId)` \* | asks what became of a request; needs `queries` |
| `session.pollLists(window)`, `session.pollIds(window)` | the ids to `get`, as `{current, previous, stored}` or in one list; `stored` is for skipped frames |
| `session.receive(id, frame)` | opens a frame and returns an event |
| `session.rekeyDue(now)`, `session.startRekey(now)` | whether a rekey is due; its frame |
| `session.revoke()` | ends the session and returns the frame that tells the wallet (§5.4); a pending request loses its answer |
| `session.acceptRevoke()` | ends the session after `revokeBehind` |
| `session.isRevoked()` | whether either side ended the session |
| `session.requestAccess(modules)` \* | asks for access modules; needs `access` |
| `session.grantedModules()`, `session.supportedModules()` | the modules you hold; the modules the wallet has |
| `session.viewOnly()` | whether payments are off |
| `session.queryAddress()` \*, `session.requestSignIn(origin, nonce, issuedAt, expires, algs)` \*, `session.queryHistory(cursor)` \* | use a granted module; cursor `0n` is the newest page |
| `new Mailbox({relay, ohttpRelay, keysHash}, {ohttpRelay})` | the mailbox client; the optional second argument is your own relay |
| `put(id, frame)`, `get(id)`, `delete(id)` | the mailbox calls; `get` gives null when the id is empty |
| `devRelay()` | true in a build that accepts `http://` relays |

An event is `{kind, requestId, queryId, status, txid, height, reason, epoch, reply}`,
plus the fields of access modules. `txid` is in explorer byte order.

| `kind` | Meaning |
|---|---|
| `paymentResult` | `status` is `broadcast`, `declined`, `notBuilt` or `builtUnsent` |
| `requestStatus` | `status` is one of those, or `mined`, `expired`, `unknown`, `waiting` |
| `pairingConfirmed` | the person confirmed the pairing on the wallet |
| `rekeyed` | the keys changed; send the frame in `reply`, if any |
| `revokeBehind` | the wallet ended the session; read its earlier frames, then call `acceptRevoke` (§5.4) |
| `revoked` | the session has ended |
| `ignored` | nothing to do |

## Access modules: explorers, dapps, sign-in

After pairing, a page can ask a wallet that declared `access` for these modules
([ACCESS](https://github.com/zeconnect/zeconnect/blob/main/docs/ACCESS.md)):

| Bit | Module | Call | Answer (`kind`: fields) |
|---|---|---|---|
| `1` | `address` | `queryAddress` | `address`: `address`, a unified address with an Orchard receiver and no transparent one |
| `2` | `signIn` | `requestSignIn` | `signInPending` per part, then `signIn`: `status`, which is `signed` (with `alg`, `publicKey`, `signature`), `declined` or `noAcceptedAlgorithm` |
| `4` | `appHistory` | `queryHistory` | `history`: `read`, `since`, `next`, `entries` (`txid`, `state`, `height`, `time`, `inZat`, `outZat`), for this session's transactions only |
| `16` | `fullHistory` | `queryHistory` | `history` of the whole account, from the grant's `since` |

- The wallet answers `requestAccess(bits)` with `accessGrant`: `modules` (all you now
  hold), `supported` and `since`. The person may grant less than you asked for.
- The wallet may take modules away later: an `accessGrant` whose `requestId` is all
  zero.
- A call for a module you do not hold throws `Access("module not granted")`.
- For a view-only pairing, pair with `maxZat` `0n`. The page can then request no
  payment. A wallet that does not declare `viewOnly` makes `onMsg1` throw
  `AccessUnsupported`.

`requestSignIn` takes your page's `origin` (`https://host[:port]`), a 32-byte `nonce`
from your server, a validity of at most 24 hours, and the algorithms your server
accepts, preferred first: `1` ML-DSA-44, `2` ML-DSA-65, `3` ML-DSA-87. The package
checks the signature. Your server must check it again (ACCESS §5.3). The key differs
for each origin and account, so two sites cannot link a person by key.

This code needs the Usage code, and your `mailbox` and `page`:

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

- **iPhone:** open the wallet with its pairing link, `link_prefix#offer` (§2.1). The
  person compares the code, approves, and returns with the back link in the status bar.
- **Android:** the same link opens the wallet only if the link host's
  `assetlinks.json` names the installed wallet's signing key. Otherwise the browser
  loads the host's web page. You can show a QR code instead.
- **Android:** Chrome pauses your page while the wallet is in front. The person must
  return to the browser before the wallet can show the code.

## Limits

- The code has not had an external audit.
- A web page cannot pair without a code (§2.2).
- An unfinished pairing cannot be saved. If the page reloads, or the phone stops the
  browser, the person pairs again from a new offer.
- Without `lifecycle`, a request has no end time and cannot be taken back.
- The page calls only the relay, across origins. The zeconnect relay allows this.

## Tests

- `tests/app.rs`, in a headless browser:

  ```sh
  CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    WASM_BINDGEN_USE_BROWSER=1 cargo test --target wasm32-unknown-unknown
  ```

- `tools/types-test.sh` checks the package's TypeScript types.
- `tools/e2e.sh` runs the Usage and Access modules code above in headless Chrome,
  with a local mailbox and relay.
