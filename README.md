![zeconnect](.github/assets/banner.png)

# zeconnect

zeconnect is a protocol that connects any app or website to a Zcash wallet. The
connection is private and post-quantum encrypted.

The app sends a request, the user approves it in the wallet, and the wallet returns
the result. The app never gets a spending key or a viewing key.

## Features

- **Pairing:** QR code, Android intent or iOS Universal Link
- **PQ encryption:** end to end, X25519 + ML-KEM-768 (X-Wing)
- **Forward secrecy:** new session keys after 20 messages or 24 hours, whichever comes
  first
- **Asynchronous:** store-and-forward mailbox, unread messages kept at least 14 days
- **Metadata privacy:** Oblivious HTTP relay, fixed-size messages
- **Permissions:** granted per app, view-only mode
- **Approval:** every payment, in the wallet
- **Platforms:** Android, iOS, web

## Requests

- **Payment:** one or more recipients in one transaction, to shielded (Orchard) or
  transparent addresses; the wallet marks transparent payments as public
- **Payment status**
- **Swap:** payment in another asset, through a public ZEC deposit
- **Address:** shielded, unique to the app
- **Sign-in:** ML-DSA signature
- **Transaction history**

The wallet chooses which requests it supports.

## Use cases

- **Merchants:** request payment at checkout and get the transaction id back
- **Block explorers and portfolio pages:** a user's own transactions, view-only
- **Websites and dapps:** connect a wallet and sign in with it; the wallet signs the
  site's one-time challenge with a key used only for that site
- **Payouts and shared bills:** several recipients at once

## Specification

- [CONNECT](docs/CONNECT.md): the protocol
- [SWAP](docs/SWAP.md): payments by swap, optional
- [ACCESS](docs/ACCESS.md): addresses, sign-in and history, optional

All three are drafts.

## Use it

- **In a Flutter wallet:** [the wallet package](dart/zeconnect_wallet/README.md)
- **In a web page:** [the web package](web/README.md)
- **In another app:** [build the library](docs/DEVELOPING.md#build-the-library-into-an-app).
  [Splitz](https://github.com/Splitzapp/splitz/tree/main/app/lib/src/connect)
  is a Flutter app that does this.

## Note

- This code has not had an external audit.
- No wallet for real money supports zeconnect yet. You can
  [try payments on testnet](https://github.com/Splitzapp/splitz/blob/main/docs/TESTNET.md).
- One operator runs both the mailbox and the relay deployed today, so it could
  link an app's address to its wallet's. The specification asks for two.
- The post-quantum protection covers the session. Payments on chain use Zcash's
  own cryptography.
- Most of the code and documentation here was written with AI tools (Claude
  Code). The maintainer directs the work and is responsible for all of it.

## For developers

`./ci.sh` runs the tests. [Developing](docs/DEVELOPING.md) has the layout, what
is tested, and how to run a mailbox. Report a vulnerability as
[SECURITY.md](SECURITY.md) says.

## License

MIT or Apache-2.0, at your option.
