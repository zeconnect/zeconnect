![zeconnect](.github/assets/banner.png)

# zeconnect

zeconnect is a protocol that connects any app or website to a Zcash wallet. The
connection is private and post-quantum encrypted.

The app sends a request, the user approves it in the wallet, and the wallet returns
the result. The app never gets a spending key or a viewing key.

## Features

- **Pairing:** QR code, Android intent or iOS Universal Link, confirmed by comparing a
  six-digit code or, on the same phone, by approving it in the wallet
- **PQ encryption:** end to end, hybrid X25519 + ML-KEM-768 (X-Wing), to protect
  messages recorded today against a future quantum computer
- **Forward secrecy:** new session keys after 20 messages or 24 hours, whichever comes
  first; used message keys are deleted
- **Asynchronous:** the app and the wallet need not be online together; a mailbox keeps
  unread messages at least 14 days
- **Metadata privacy:** fixed-size messages through an Oblivious HTTP relay; the relay
  does not see the messages, and the mailbox does not see IP addresses
- **Permissions:** address, sign-in and history are granted per app and can be
  withdrawn; a view-only app cannot request payments
- **Approval:** the wallet shows every recipient, amount and the fee, and pays only when
  the user approves
- **Platforms:** apps on Android, iOS and the web; wallets on Android and iOS, and from
  the next version on macOS, Linux and Windows

## Requests

- **Payment:** one or more recipients in one transaction, to shielded (Orchard) or
  transparent addresses; the wallet marks transparent payments as public
- **Payment status:** whether it was sent, mined, declined or expired, and its
  transaction id
- **Swap:** payment in another asset, such as USDC, through a public ZEC deposit; the
  wallet chooses the swap provider
- **Address:** shielded, unique to the app and the same for the whole session
- **Sign-in:** post-quantum signature (ML-DSA) of a random number from the site, with a
  key used only for that site
- **Transaction history:** the app's own transactions, or the whole account's from a date
  the user chooses

The wallet chooses which requests it supports.

## Use cases

- **Merchants:** request payment at checkout and get the transaction id back
- **Block explorers and portfolio pages:** a user's own transactions, view-only
- **Websites and dapps:** connect a wallet and sign in with it, without a password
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
