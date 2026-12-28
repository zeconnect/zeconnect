# Security

## Reporting a vulnerability

Report it privately through GitHub: the repository's **Security** tab, then
**Report a vulnerability**
(<https://github.com/zeconnect/zeconnect/security/advisories/new>). Do not
open a public issue for a vulnerability.

Include the affected component and commit, the steps or a proof of concept
that reproduce it, and what an attacker gains. The reply comes in the same
private advisory.

## Scope

| Path | Component |
|---|---|
| `docs/CONNECT.md`, `docs/SWAP.md`, `docs/ACCESS.md` | The protocol specification and its extensions. |
| `model/` | The ProVerif model. |
| `core/` | The Rust implementation. |
| `ffi/` | The uniffi binding. |
| `mailbox/` | The mailbox directory server and the Oblivious HTTP relay. |
| `tls-front/` | The TLS terminator in front of the mailbox and the relay. |
| `ct/` | The constant-time check run on the built binary. |
| `diff/` | The second implementation and the differential lane. |
| `dart/zeconnect_wallet/` | The wallet-side Dart kit. |
| `web/` | The app side for web pages (WebAssembly) and its mailbox client. |

## Web apps

A web page that uses `web/` is an app (docs/CONNECT.md) whose code its
site serves on every load. What follows holds in addition to CONNECT §8.

- The session's keys live in the page: in memory while it runs, and in
  whatever browser storage the page writes `Session.toBytes()` to. Any
  script running in the site's origin can read them, and the site can
  serve different code on any load. A web app is as trustworthy as its
  server and every script that server lets run. The wallet still shows
  each request and the person approves it there; the keys let their
  holder send requests and read results in this session, not spend.
  Encrypting the stored bytes under a non-extractable WebCrypto key does
  not change this: the browser keeps that key in the same origin's
  storage (Chrome 159 writes its bytes to the origin's IndexedDB files),
  and any script in the origin can use it.
- One origin runs at most one live session: two tabs running the same
  stored session reuse a key and nonce, which gives away the frames sealed
  under them (CONNECT §3). The binding cannot see another tab; the page
  holds a Web Lock while it runs a session, as `web/README.md`'s Usage
  block does.
- The browser sends an `Origin` header naming the site with every
  cross-origin call: to the relay, with each mailbox operation and with the
  fetch of the gateway's key configuration. The relay sees the client
  address and the site together; the directory sees neither, since the
  relay forwards no header of the page's to the gateway (CONNECT §8).
- Sites are advised to serve the page with a strict Content-Security-Policy
  (`script-src 'self'`, plus `'wasm-unsafe-eval'` for the module), to pin
  every script and the `.wasm` with Subresource Integrity, and to load no
  third-party script.

## Status

- The code has not had an external audit. Do not use it with money you
  cannot afford to lose.
- Supported: `main` and the latest `zeconnect_wallet-v*` release.
- Known limits are listed in [docs/CONNECT.md](docs/CONNECT.md) §8. A report
  is still welcome when it shows a path that section does not cover.
