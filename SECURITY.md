# Security

## Reporting a vulnerability

Do not open a public issue.
[Report it privately](https://github.com/zeconnect/zeconnect/security/advisories/new)
on GitHub. Say which component and commit are affected, how to reproduce it, and
what an attacker gains.

## Scope

The specifications and all code in this repository
([layout](docs/DEVELOPING.md#layout)).

## Web apps

These limits apply to a web page that uses `web/`, in addition to
[docs/CONNECT.md](docs/CONNECT.md) §8.

- **The site is trusted.** Any script in the site's origin can read the session's
  keys, and the site can serve different code on any load. The keys let their
  holder send requests and read results, not spend: the person still approves
  each request in the wallet.
- **Encrypting the stored session does not help.** Any script of the origin can
  use a WebCrypto key the browser stores for it, even a non-extractable one.
- **Run one live session per origin.** Two tabs that run the same stored session
  reuse a key and nonce, which gives away the frames sealed under them
  (CONNECT §3). Hold a Web Lock while a session runs, as the Usage code in
  [web/README.md](web/README.md#usage) does.
- **The relay sees the client's address and the site together.** The browser
  sends an `Origin` header with every call to the relay. The mailbox directory
  sees neither.
- **Protect the page.** Serve it with a strict Content-Security-Policy
  (`script-src 'self'`, plus `'wasm-unsafe-eval'` for the module), pin every
  script and the `.wasm` with Subresource Integrity, and load no third-party
  script.

## Status

- The code has not had an external audit. Do not use it with money you cannot
  afford to lose.
- Supported: `main` and the latest `zeconnect_wallet-v*` release.
- Known limits are in [docs/CONNECT.md](docs/CONNECT.md) §8. Do report a path
  that section does not cover.
