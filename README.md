![zeconnect](.github/assets/banner.png)

# zeconnect

zeconnect is a protocol that connects any app or website to a Zcash wallet. The
connection is private and post-quantum encrypted.

The app asks, the person approves in the wallet, and the answer comes back. The
app never gets a spending key or a viewing key.

## Features

- **Connect once.** Scan the app's QR code with the wallet. If the app and the
  wallet are on the same phone, the app opens the wallet instead.
- **Post-quantum encryption.** Messages between the app and the wallet are
  encrypted end to end with X25519 and ML-KEM-768 together.
- **Fresh keys.** The keys change after a day or 20 messages, so keys stolen later
  do not open messages from before the change.
- **Messages wait.** The app and the wallet need not be open at the same time. A
  mailbox holds the messages and cannot read them.
- **Hides who is talking.** A relay keeps network addresses from the mailbox, and
  every message has the same size.
- **The person decides.** The wallet asks before every payment, and can disconnect
  an app at any time.
- **Only what is needed.** An app gets the permissions the person picks, or can
  connect to view only.
- **For phones and the web.** Android, iOS and browsers.

## What an app can ask for

- a payment, to one or several people in one shielded transaction
- a payment in another asset, by swap
- a shielded address made for that app
- a sign-in, with a post-quantum signature
- transaction history

A wallet chooses which of these it offers.

## Where it is useful

- **Merchants:** ask for a payment at checkout and see that it was sent.
- **Block explorers and portfolio pages:** show a person their own transactions.
- **Websites and dapps:** sign in without a password.
- **Payouts and shared bills:** pay several people at once.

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
