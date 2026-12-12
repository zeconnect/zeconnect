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
| `docs/CONNECT.md` | The protocol specification. |
| `model/` | The ProVerif model. |
| `core/` | The Rust implementation. |
| `ffi/` | The uniffi binding. |
| `mailbox/` | The mailbox directory server and the Oblivious HTTP relay. |
| `tls-front/` | The TLS terminator in front of the mailbox and the relay. |
| `ct/` | The constant-time check run on the built binary. |
| `diff/` | The second implementation and the differential lane. |
| `dart/zeconnect_wallet/` | The wallet-side Dart kit. |

## Status

- The code has not had an external audit. Do not use it with money you
  cannot afford to lose.
- Only `main` is supported; there are no releases.
- Known limits are listed in [docs/CONNECT.md](docs/CONNECT.md) §8. A report
  is still welcome when it shows a path that section does not cover.
