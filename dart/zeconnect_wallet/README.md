# zeconnect_wallet

Lets apps and websites connect to your Flutter wallet, over
[zeconnect](../../README.md). They can ask for payments and, if your wallet offers
it, an address, a sign-in or a view of transactions. Your wallet builds, signs and
sends every payment. The package brings the connection and the screens to approve
payments.

It needs Android or iOS 15 or later, and Flutter 3.41.6 or later.

**The released version is 0.2.1. Use
[its instructions](https://github.com/zeconnect/zeconnect/blob/zeconnect_wallet-v0.2.1/dart/zeconnect_wallet/README.md).**
This page is for `main`, the next version.

## Add it to your wallet

1. **Add the package** ([how](REFERENCE.md#add-the-package)).
2. **Connect it to your wallet.** Copy
   [`wallet_session.dart`](example/lib/wallet_session.dart) and write
   `MyWallet`: your secure storage, your history, and how you build and send a
   payment.
3. **Keep the session out of backups**
   ([settings](REFERENCE.md#keep-the-session-out-of-backups)). A restored old
   copy breaks its encryption.
4. **Android: block overlays** ([code](REFERENCE.md#block-overlays-on-android)),
   so no other app can cover your approval screen.
5. **iOS: set up a link** ([how](REFERENCE.md#ios)), so apps on the same phone
   can open your wallet. Android needs no setup for this.
6. **When the wallet locks,** call `session.pause()`. When it unlocks, call
   `session.openForRequests()`.
7. **Before you erase the wallet or an account,** wait for
   `session.disconnect()` ([details](REFERENCE.md#disconnect)).

## Rules

- Pay exactly what the request asks, in one transaction. If you cannot, throw
  `CannotPay`.
- Sign only inside the `send` function you return.
- If a signed payment may have gone out, return `SendEnd.storedNotSent`. Return
  `SendEnd.beforeSigning` only when nothing was signed: the app may then ask
  again, and your user could pay twice.
- Answer the app's questions from your own scanned history, never from a
  server.

## Privacy

The app chooses a relay, and that relay sees your user's IP address. To avoid
this, use Tor or your own relay ([how](REFERENCE.md#protect-the-ip-address)).
We know of no public relay that works for this yet.

## Test it

`package:zeconnect_wallet/testing.dart` plays the app in your tests
([example](REFERENCE.md#test-your-wallet)).

The [reference](REFERENCE.md) has every setting, hook and rule.
