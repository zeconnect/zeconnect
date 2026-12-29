![zeconnect](.github/assets/banner.png)

# zeconnect

zeconnect is a protocol, with libraries, that connects any app or website to a
Zcash wallet. The connection is private and post-quantum encrypted.

The app asks, the person approves in the wallet, and the answer comes back. The
app never gets a spending key or a viewing key.

## Features

- **Payments.** Pay one or more people in one shielded transaction. The app gets
  the result and the transaction id.
- **Payment status.** The app can ask later what became of a payment.
- **Swaps.** Pay somebody in another asset, such as USDC, from ZEC. This one is
  public on chain.
- **Address.** The app gets a shielded address made for it alone.
- **Sign-in.** A person signs in to a site with their wallet, with a post-quantum
  signature.
- **History.** The app sees its own transactions, or the whole account from a
  date the person picks.
- **View only.** An app can connect without being able to ask for payments.
- **Privacy.** Messages are encrypted end to end. They pass through a mailbox that
  cannot read them, behind a relay that hides the client's address.

A wallet chooses which of these it offers.

## Where it is useful

- **Shops and donations:** ask for a payment and see that it was sent.
- **Bill splitting and payouts:** pay several people at once.
- **Block explorers and portfolio pages:** show a person their own transactions,
  view only.
- **Websites and dapps:** sign in without a password.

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
