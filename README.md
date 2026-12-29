![zeconnect](.github/assets/banner.png)

# zeconnect

zeconnect is a protocol, with libraries, that connects any app or website to a
Zcash wallet: a shop, a block explorer, a bill splitter. The connection is
encrypted and post-quantum.

The app can ask for a payment, an address, a sign-in or a view of transactions.
The person approves each of these in the wallet. The app never gets a spending
key or a viewing key.

- **Payments.** One request pays one or more people in one shielded
  transaction, to Orchard receivers only. The wallet builds, signs and
  broadcasts it, then reports the result.
- **Status.** The app can ask later what became of a request.
- **Access, if the wallet offers it.** An explorer can connect to view only, and
  then cannot ask for a payment. A site can use the wallet to sign a person in.
- **Privacy.** Messages are encrypted end to end and pass through a mailbox
  that cannot read them. A relay in front of it hides the client's address.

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
  No wallet offers access yet.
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
