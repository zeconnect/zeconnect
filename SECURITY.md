# Security

## Reporting a vulnerability

Do not open a public issue. Report it privately on GitHub: the **Security**
tab, then **Report a vulnerability**
(<https://github.com/zeconnect/zeconnect/security/advisories/new>). We reply
in the same private advisory.

Say which component and commit are affected, how to reproduce it, and what an
attacker gains.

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

These limits apply to a web page that uses `web/`, in addition to
[docs/CONNECT.md](docs/CONNECT.md) §8.

- **The site is trusted.** The page keeps the session's keys in memory and
  wherever it stores `Session.toBytes()`. Any script in the site's origin can
  read them, and the site can serve different code on any load. The keys let
  their holder send requests and read results in this session, not spend: the
  person still approves each request in the wallet.
- **Encrypting the stored session does not help.** The browser keeps a
  non-extractable WebCrypto key in the same origin's storage, where any script
  of the origin can use it.
- **Run one live session per origin.** Two tabs that run the same stored
  session reuse a key and nonce, which gives away the frames sealed under them
  (CONNECT §3). The package cannot see another tab: hold a Web Lock while a
  session runs, as the Usage block in [web/README.md](web/README.md) does.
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
