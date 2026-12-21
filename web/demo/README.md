# zeconnect web demo

A static site with four pages over `@zeconnect/web` and the deployed mailbox
route (`mailbox.splitz.fyi`, relayed through `relay.splitz.fyi`):

- `index.html`, **the table.** The app side. Up to four guests scan the QR code
  and take a seat, and each one compares the six-digit code shown on their
  phone with the code on their seat. "Send the bill to every phone" sends
  every seated guest their share: pizza, drinks, coffee and tip. After every guest
  has answered, the "What the server sees" panel becomes a game: pick, from
  the messages the mailbox stored, the one that carried a given guest's
  payment.
- `wallet.html`, **a demo wallet.** It runs in the guest's browser tab
  (`wallet/`, wasm) and holds no spending key and no funds. It pairs, shows
  each request, and answers an approval with `notBuilt` and the reason
  "approved in a demo wallet, which holds no funds". Every payee is a
  synthetic testnet Sapling address (`demoAddress`). For the access modules
  it gives each session a random Orchard-only testnet address with no key
  behind it, signs in with keys derived from a random seed kept in the
  browser's local storage, and answers history and "can you pay" from a
  fixed pretend account of 1.29 ZEC.
- `places.html`, **one wallet, three places.** Three apps on one screen, each
  paired with the same phone through its own QR code. A place asks for an
  access module (`docs/ACCESS.md`) only when a button needs it, and the
  phone asks one yes-or-no question. The box office books a ticket (a
  payment with its request code) and refunds it to an address only it is
  given. The tax helper pairs view only, cannot ask for a payment, adds up
  the pretend account's payments since 1 January as soon as the phone
  agrees, and makes a CSV file for an accountant in the page. The private
  explorer, also view only, lists each of those transactions; it looks
  nothing up, and says that a real one would do so without its server
  learning which.
- `trip.html`, **a travel assistant.** A scripted chat finds one room for
  0.08 ZEC, pairs with the person's wallet, asks it to pay, and books only
  when the wallet answers that the payment was sent. `?payTo=` and
  `?wallet=` as for the shop.
- `shop.html`, **a ticket shop.** One product at 0.0001 ZEC and a "Pay with
  your Zcash wallet" button: the shop pairs (the README's Usage block), asks
  for one payment, and shows what the wallet answered. `?payTo=` names the
  payee and `?wallet=` the wallet's pairing link prefix (CONNECT §2.1), so a
  real wallet can pay a real address; without them it pays a demo testnet
  address through `wallet.html`, which sends nothing.
- `play.html`, **the playground.** An editor that runs the README's Usage
  block (`pkg/usage.js`) against a demo wallet in the same page.

Nothing reaches the chain. A query string `?relay=&ohttp=&keysHash=` points
the pages at another route, and the pages pass it on to the pages they link
to.

## Build and test

```sh
web/demo/tools/build.sh [OUT_DIR]   # default web/demo/out; serve it as static files
web/demo/tools/test.sh              # wallet tests in Chrome, then the e2e on a local mailbox
python3 web/demo/tools/e2e.py OUT_DIR deployed   # the e2e against the deployed route
```

`?offerSecs=` (how long one seat's QR code stays valid, default 300) and
`?answerSecs=` (how long the table waits for a guest's answer, default 180)
take 1..3600 seconds.

## Hosting

The output directory is a static site. `site/_headers` is in Cloudflare Pages
form (developers.cloudflare.com/pages/configuration/headers/) and sets:

- a Content-Security-Policy whose `connect-src` names only the deployed
  mailbox and relay, so a page on this host cannot be pointed at another
  route;
- `application/wasm` for `.wasm` files;
- `no-referrer` and `nosniff`.

`tools/e2e.py` serves the site with these headers and fails on any CSP
refusal in the browser log. On Cloudflare Pages, `npx wrangler pages deploy
web/demo/out` uploads the directory and asks for the project name the first
time. Another host needs the same headers.

`build.sh` passes any further arguments to both cargo builds. A local
`http://` mailbox needs `--features dev-relay`. `e2e.py` writes a screenshot
of each step to `$SHOTS` when that variable names a directory. The fonts are
Young Serif and Geist, under the SIL Open Font License, and their licences
sit beside them in `site/fonts/`.
