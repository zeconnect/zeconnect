    ZIP: Unassigned
    Title: zeconnect Swap Payments
    Owners: keerthi-chandan <kamalsutra.in.pt@gmail.com>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-12-13
    License: MIT


# Terminology

The key word "MUST" in this document is to be interpreted as described in
BCP 14 [^BCP14] when, and only when, it appears in all capitals.

The terms "app" (A), "wallet" (W), "session", "WalletHello" and "AppHello"
are to be interpreted as defined in the zeconnect ZIP
[^draft-keerthi-chandan-zeconnect], which this ZIP extends and requires.
"CONNECT §n" names section n of that ZIP; §n alone names a section of this
document.

File paths in code font, such as `core/src/messages.rs`, name files in the
reference implementation repository [^zeconnect].


# Abstract

This ZIP specifies an optional extension of zeconnect
[^draft-keerthi-chandan-zeconnect], the private post-quantum session between
an app and a Zcash wallet. With it, a paired app asks the wallet to pay a
recipient in another asset on another chain, such as USDC on Base, through a
cross-chain swap. The app names the amount of ZEC to send, the asset, the
chain, the recipient's address on that chain and an optional label; it sends
no Zcash address and takes no quote. The wallet chooses the provider, takes a
quote, shows it on its own approval screen, pays the ZEC deposit in one
transaction, and returns the transaction id, the provider, the deposit
address and the provider's reference, with which the app follows the swap. The extension adds two message types, 0x16 and 0x17, gated on the
WalletHello capability `swaps`; a session with a wallet that does not set it
carries no swap.

Unlike every other zeconnect payment, a swap is not private: the deposit is a
transparent output, the payout is public on its own chain, and the provider
learns the amount, the recipient and the time. With a public quote, anyone
can match the deposit to the payout. A swap result says that the deposit was
sent, not that the recipient was paid.


# Motivation

A debt can be owed in an asset other than ZEC, such as USDC on Base. The
wallet already holds the keys, chooses its providers and keeps the refund
address, so it is the party that can run the swap; the app names only what
is sent and what the recipient is paid in.

A swap deposit is a transparent output, and the payout is public on its
own chain (§3). The zeconnect ZIP pays only shielded receivers (CONNECT §6.2
rule 1). Keeping swaps in this separate document leaves the base protocol
shielded-only: a wallet that does not implement this extension leaves
`swaps` unset, and a session with it carries no swap.


# Privacy Implications

A swap is the one path on which a paired wallet pays a transparent output.
It gives up, for that payment, the privacy that zeconnect otherwise keeps;
§3 states the limits.

- **On chain.** The deposit is a transparent output on the Zcash chain, and
  the payout is public on its own chain. With a public quote, anyone can
  match the deposit to the payout.
- **The provider.** The provider the wallet chooses learns the amount, the
  recipient and the time of the swap.
- **The app.** The app takes no quote and sends no Zcash address. What it
  learns of the swap (the provider, the deposit address and memo, the
  provider's reference) is the wallet's word. If the app follows the swap
  with the provider (§2, Result), its queries name the deposit address and
  so identify the swap to the provider.
- **Wallets without the extension.** A session with a wallet that did not
  set `swaps` carries no swap, so its payments stay shielded.

**Trust assumption.** The provider delivers what it quoted. Nothing in this ZIP
proves delivery; a swap payment is confirmed by the recipient, never by the
ZEC leg alone.


# Requirements

Each goal names the sections that meet it.

- A paired wallet can pay a recipient in another asset on another chain,
  with the app naming only the amount of ZEC, the asset, the chain and the
  recipient (§2).
- The app takes no quote and sends no Zcash address; the wallet chooses the
  provider, holds the refund and shows the quote on its own approval screen
  (§2 rules 5 and 6).
- The recipient is paid the asset on the chain the app named, never the same
  symbol on another chain (§2 rule 3).
- The app can follow the swap, and never takes a sent deposit for a
  delivered payout (§2, Result).
- The zeconnect base protocol stays shielded-only: a wallet that does not
  implement this extension carries no swap (§1, §2 rule 1).
- A swap request shares request ids, request codes and status queries with
  payment requests (§2 rule 7).


# Specification

## 1. Capability

WalletHello bit 4, `swaps` (CONNECT §6.1), declares that the wallet takes
SwapPaymentRequests. A wallet that does not implement this document MUST
leave it unset. Types 0x16 and 0x17 are registered in CONNECT §7 for this
document.

## 2. Swap payment (A → W type 0x16, W → A type 0x17)

A debt owed in another asset on another chain is paid by a swap: ZEC goes
to a provider's deposit address and the provider delivers the asset to the
recipient. The wallet chooses the provider, takes the quote, pays the
deposit and holds the refund; A names only what is sent and what the
recipient is paid in. A sends no Zcash address, so CONNECT §6.2 rule 1 is
unaffected: the deposit address is the wallet's provider's, never A's.

```
SwapPaymentRequest (0x16): request_id [16]  random
                           zat        u64    ZEC the deposit sends, exactly
                           asset      str16  1..=32   what the recipient is paid in, e.g. USDC
                           chain      str16  1..=32   where it is delivered, e.g. base
                           recipient  str16  1..=128  the recipient's address on that chain
                           label      str16  0..=96   who is paid; empty for none
SwapPaymentResult (0x17):  request_id      [16]
                           status          u8     as CONNECT §6.3: 0 broadcast, 1 declined, 2 not built, 3 built, not sent
                           txid            [32]   as CONNECT §6.3, explorer byte order
                           provider        str16  0..=64   status 0, 3: the provider's name, not empty
                           deposit_address str16  0..=128  status 0, 3: where the deposit went, not empty
                           deposit_memo    str16  0..=128  the memo the deposit carried; empty for none
                           reference       str16  0..=128  the provider's id for the swap; empty when the
                                                           deposit address is its id
                           reason          str16  0..=200  empty when status 0
```

Rules for the sender, re-checked by the receiver before it shows anything:

1. **Gated.** A sends 0x16 only to a wallet whose WalletHello set `swaps`;
   a wallet that did not set it MUST refuse one.
2. **Amount.** `zat` is 1..=`max_zat` (CONNECT §6.1 AppHello). It is what leaves
   for the deposit, not counting the fee, and is the figure A records.
3. **Asset and chain together.** `asset` and `chain` are 1..=32 bytes of
   printable ASCII (`0x21..=0x7E`), and `recipient` 1..=128 bytes of the
   same. The wallet matches its provider's assets on both halves together,
   ASCII letters compared without case and every other byte exactly, and
   MUST refuse the request (status 2) unless exactly one asset matches: one
   symbol exists on many chains, and a match on the symbol alone delivers
   to a network the recipient cannot reach. Chains are named as NEAR
   Intents 1Click names them (`GET /v0/tokens`, field `blockchain`)
   [^oneclick].
4. **Label.** A non-empty `label` is held to CONNECT §6.2 rule 8: 1..=96 bytes and
   the same characters. It is A's claim; the wallet shows it beside the
   recipient, never in its place.
5. **Exact input.** A wallet that accepts the request takes a quote that
   sends exactly `zat` and delivers `asset` on `chain` to `recipient`,
   with any refund to an address of its own account. It pays the deposit
   in one transaction whose outputs are the deposit (exactly `zat`, with
   the memo the provider requires), change to its own account and the fee,
   and nothing else. A wallet that cannot — no provider carries the asset,
   the recipient is not an address on that chain, the provider quotes
   another amount — MUST refuse the whole request (status 2) and pays nothing
   in its place.
6. **Shown before approval.** The wallet's approval screen shows the
   recipient, asset, chain, label, `zat`, the provider, what the provider
   quotes the recipient receives, the deposit address, and that the
   deposit and the payout are each visible on their own chain.
7. **Request ids** are shared with CONNECT §6.2: one id space, one duplicate rule,
   one pending limit. A swap request has a request code (CONNECT §6.2.1) as a
   payment request does, and a RequestStatusQuery (CONNECT §6.4) asks about it as
   about any other; its txid is the deposit's.

**Result.** The CONNECT §6.3 status table, the in-doubt rule (a wallet in doubt
reports 3) and the txid rules hold unchanged. A MUST refuse a SwapPaymentResult
for a request that was not a SwapPaymentRequest, and a PaymentResult for one
that was. For status 0 and 3, `provider` and `deposit_address` are not empty:
a built deposit has a quote behind it, and A needs both to follow the swap.
For status 1 and 2, `provider`, `deposit_address`, `deposit_memo` and
`reference` are empty. `provider`, `deposit_address`, `deposit_memo` and
`reference` are printable ASCII (`0x21..=0x7E`) when not empty.

A follows the swap with the provider, by `deposit_address` and
`deposit_memo`, or by asking the recipient: a swap payment is confirmed by
the recipient, never by the ZEC leg alone.
The wallet's result says the deposit was sent, not that the recipient was
paid.

## 3. Privacy and Security Considerations

- A swap's deposit is a transparent output, and its payout is public on
  its chain. The wallet's provider learns the amount, the recipient
  and when; with a public quote, anyone can match the deposit to the
  payout. The deposit address, `provider` and `reference` in a
  SwapPaymentResult are the wallet's word.
- The wallet's result says the deposit was sent, not that the recipient
  was paid (§2, Result).


# Rationale

- **A separate document.** The swap is the one path on which a paired
  wallet pays a transparent output and a third party learns the payment.
  A wallet that implements only the zeconnect ZIP keeps every payment
  shielded.
- **The wallet runs the swap.** A sends no Zcash address and contacts no
  provider; the wallet that pays the deposit is the one that holds the
  refund and shows the quote on its own approval screen (§2 rule 6).
- **Asset and chain matched together.** One symbol exists on many chains;
  a match on the symbol alone could deliver to a network the recipient
  cannot reach (§2 rule 3).


# Reference Implementation

In the zeconnect repository [^zeconnect], licensed under either the MIT or
the Apache-2.0 license: `core/src/messages.rs` (`SwapPaymentRequest`,
`SwapPaymentResult`), `core/src/session.rs` (gating and request ids),
`ffi/src/lib.rs`, `dart/zeconnect_wallet`, and `diff/connect_ref.py`.


# Test Vectors

`core/examples/gen_vectors.rs` generates swap cases (wallets with and
without `swaps`, every result status), which `diff/run.sh` checks against
the Python implementation along with controls that each rule refuses. The
published `core/tests/vectors/connect-v1.json` carries no swap case.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^draft-keerthi-chandan-zeconnect]: [Draft ZIP: zeconnect: Private Post-Quantum Sessions between Apps and Zcash Wallets](CONNECT.md)

[^zeconnect]: [zeconnect reference implementation](https://github.com/zeconnect/zeconnect)

[^oneclick]: [NEAR Intents 1Click Swap API, OpenAPI description](https://1click.chaindefuser.com/docs/v0/openapi.yaml)
