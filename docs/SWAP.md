    ZIP: Unassigned
    Title: zeconnect Swap Payments
    Owners: Kamal Keerthi Chandan <chandan.kvkk@gmail.com>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-12-13
    License: MIT


# Terminology

The key words "MUST", "MUST NOT" and "SHOULD" in this document are to be
interpreted as described in BCP 14 [^BCP14] when, and only when, they appear
in all capitals.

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
cross-chain swap. The app names the amount of ZEC to send, the asset by its
CAIP-19 identifier, which also names its chain, the recipient's address on
that chain and an optional label; it sends
no Zcash address and takes no quote. The wallet chooses the provider, takes a
quote, shows it on its own approval screen, pays the ZEC deposit in one
transaction, and returns the transaction id, the provider, the deposit
address and the provider's reference, with which the app follows the swap. The
extension adds two message types, 0x16 and 0x17, gated on the
WalletHello capability `swaps`; a session with a wallet that does not set it
carries no swap.

Unlike every other zeconnect payment, a swap is not private: the deposit is a
transparent output, the payout is public on its own chain, and the provider
learns the amount, the recipient and the time. With a public quote, anyone
can match the deposit to the payout. A swap result says that the deposit was
sent, not that the recipient was paid.


# Motivation

A payment can be due in an asset other than ZEC, such as USDC on Base. The
wallet already holds the keys, chooses its providers and keeps the refund
address, so it is the party that can run the swap; the app names only what
is sent and what the recipient is paid in.

A swap deposit is a transparent output, and the payout is public on its
own chain (§3). The zeconnect ZIP pays only Orchard receivers (CONNECT §6.2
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
  learns of the swap (the provider, the deposit address, the provider's
  reference) is the wallet's word. If the app follows the swap
  with the provider (§2, Result), its queries name the deposit address and
  so identify the swap to the provider.
- **Wallets without the extension.** A session with a wallet that did not
  set `swaps` carries no swap, so it pays only shielded recipients.

**Trust assumption.** The provider delivers what it quoted. Nothing in this ZIP
proves delivery; a swap payment is confirmed by the recipient, never by the
ZEC leg alone.


# Requirements

Each goal names the sections that meet it.

- A paired wallet can pay a recipient in another asset on another chain,
  with the app naming only the amount of ZEC, the asset and the recipient
  (§2).
- Assets and chains are named by the open Chain Agnostic standards, CAIP-2
  and CAIP-19, and recipients by CAIP-10, never by a provider's names (§2
  rule 3, §2.1).
- The app takes no quote and sends no Zcash address; the wallet chooses the
  provider, holds the refund and shows the quote on its own approval screen
  (§2 rules 5 and 6).
- The recipient is paid exactly the token the app named, never another
  token with the same symbol, on that chain or another (§2 rule 3).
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

A payment due in another asset on another chain is made by a swap: ZEC goes
to a provider's deposit address and the provider delivers the asset to the
recipient. The wallet chooses the provider, takes the quote, pays the
deposit and holds the refund; A names only what is sent and what the
recipient is paid in. A sends no Zcash address, so CONNECT §6.2 rule 1 is
unaffected: the deposit address is the wallet's provider's, never A's.

```
SwapPaymentRequest (0x16): request_id [16]  random
                           zat        u64    ZEC the deposit sends, exactly
                           asset      str16  1..=179  what the recipient is paid in: a CAIP-19 asset
                                                      type, whose CAIP-2 chain id is where it is delivered
                           recipient  str16  1..=128  the recipient's address on that chain, a CAIP-10
                                                      account_address
                           label      str16  0..=96   who is paid; empty for none
                           the next two exactly when W set `lifecycle` (CONNECT §6.7):
                           expires    u64    unix seconds, above 0
                           owed       str16  0..=40   the amount of `asset` the debt comes to; empty for none
SwapPaymentResult (0x17):  request_id      [16]
                           status          u8     as CONNECT §6.3: 0 broadcast, 1 declined, 2 not built, 3 built, not sent
                           txid            [32]   as CONNECT §6.3, explorer byte order
                           provider        str16  0..=64   status 0, 3: the provider's name, not empty
                           deposit_address str16  0..=128  status 0, 3: where the deposit went, not empty
                           deposit_memo    str16  0..=128  the memo the deposit carried; empty for a
                                                           transparent deposit, which carries none
                           reference       str16  0..=128  the provider's id for the swap; empty when the
                                                           deposit address is its id
                           reason          str16  0..=200  empty when status 0
                           quoted          str16  0..=40   exactly when W set `lifecycle`: the amount of `asset`
                                                           the quote delivers to the recipient; empty when unknown
```

Rules for the sender, re-checked by the receiver before it shows anything:

1. **Gated.** A MUST send 0x16 only to a wallet whose WalletHello set
   `swaps`; a wallet that did not set it MUST refuse one.
2. **Amount.** `zat` is 1..=`max_zat` (CONNECT §6.1 AppHello). It is what leaves
   for the deposit, not counting the fee, and is the figure A records.
3. **Asset by its chain-agnostic identifier.** `asset` is a CAIP-19
   [^caip-19] asset type without an asset ID,
   `namespace:reference/asset_namespace:asset_reference`: `namespace` and
   `asset_namespace` are 3..=8 characters from `[-a-z0-9]`, `reference` is
   1..=32 from `[-_a-zA-Z0-9]` (the CAIP-2 [^caip-2] chain id), and
   `asset_reference` is 1..=128 from `[-.%a-zA-Z0-9]`, so `asset` is at most
   179 bytes. `recipient` is a CAIP-10 [^caip-10] `account_address`, 1..=128
   characters from `[-.%a-zA-Z0-9]`. In both, `%` begins an escape of two
   upper-case hexadecimal digits, as CAIP-19 recommends, and appears nowhere
   else. An escape stands for one byte of the identifier's UTF-8 form, a
   byte outside `[-.a-zA-Z0-9]` (`_` is `%5F`, `:` is `%3A`), so each
   identifier has one spelling; the decoded bytes are UTF-8. The wallet
   decodes `asset_reference` and `recipient` before using them.
   `asset_namespace` and `asset_reference` follow the CAIP-19 profile of
   the chain's namespace in the Chain Agnostic namespaces registry
   [^casa], or §2.1 for the namespaces it lists. An asset in any other
   namespace without a CAIP-19 profile has no form in this version, and
   the wallet MUST refuse it (status 2). The wallet resolves
   `asset` against its provider's assets, comparing every part exactly
   except an `eip155` asset reference, a hexadecimal address compared
   without ASCII case (its EIP-55 [^eip-55] case is a checksum), and MUST
   refuse the request (status 2) unless exactly one asset resolves. One
   symbol names many tokens on many chains; only the identifier names
   one.
4. **Label.** A non-empty `label` is held to CONNECT §6.2 rule 8: 1..=96 bytes and
   the same characters. It is A's claim; the wallet shows it beside the
   recipient, never in its place.
5. **Exact input.** A wallet that accepts the request MUST take a quote
   that sends exactly `zat` and delivers `asset` to `recipient`, with any
   refund to an address of its own account, and MUST pay the deposit in
   one transaction whose outputs are the deposit (exactly `zat`), change to
   its own account and the zero-value outputs that pad a shielded bundle,
   and nothing else. A transparent output carries no memo, so a quote whose
   deposit needs one is not used. It delivers to the whole `recipient`: an address form
   that carries a memo, tag or other destination field (a CAIP-10 profile
   may define one) is paid with that field, and an address that carries a
   checksum (an EIP-55 mixed-case address among them) passes it. A wallet
   that cannot — no provider carries the asset, the asset is on a Zcash
   chain (ZEC is paid by a CONNECT §6.2 payment, to an Orchard receiver),
   the recipient is not an address on the asset's chain, its checksum
   fails, a part of it cannot be delivered, the provider quotes another
   amount — MUST refuse the whole request (status 2) and pays nothing in
   its place.
6. **Shown before approval.** The wallet's approval screen MUST show the
   recipient, the asset by the wallet's own name for it and its chain (never
   a name from A), label, `zat`, the provider, what the provider
   quotes the recipient receives, `owed` beside it as A's figure when A gave
   one, the deposit address, and that the
   deposit and the payout are each visible on their own chain. W MUST NOT pay
   a deposit after the deadline its quote carries.
7. **Request ids** are shared with CONNECT §6.2: one id space, one duplicate rule,
   one pending limit. A swap request has a request code (CONNECT §6.2.1) as a
   payment request does, and a RequestStatusQuery (CONNECT §6.4) asks about it as
   about any other; its txid is the deposit's. It expires and is withdrawn
   as a payment request is (CONNECT §6.7); W answers with a SwapPaymentResult.

A request that fails rule 1, 2, 4 or 7, whose `asset` or `recipient` breaks
the grammar of rule 3, whose `owed` breaks its grammar or whose `expires` is 0
is dropped without a result, as CONNECT §6.3 says of a
payment request. One that passes them and that the wallet cannot serve is
answered status 2.

**Result.** The CONNECT §6.3 status table, the in-doubt rule (a wallet in doubt
reports 3) and the txid rules hold unchanged. A MUST refuse a SwapPaymentResult
for a request that was not a SwapPaymentRequest, and a PaymentResult for one
that was. For status 0 and 3, `provider` and `deposit_address` are not empty:
a built deposit has a quote behind it, and A needs both to follow the swap.
For status 1 and 2, `provider`, `deposit_address`, `deposit_memo` and
`reference` are empty. `provider`, `deposit_address`, `deposit_memo` and
`reference` are printable ASCII (`0x21..=0x7E`) when not empty.

A W that ends the session (CONNECT §5.4) in doubt about a swap whose deposit
it can no longer name answers 3 with `provider` and `deposit_address` both
`unknown`: A then holds that a deposit may have been sent and which W cannot
name, and MUST NOT ask a provider about it.

`owed` and `quoted` are decimal amounts in whole units of `asset`: one or more
digits, with no leading zero before another digit, then optionally `.` and one
or more digits; at least one digit is not zero. They are compared as numbers
(`1` and `1.00` are equal), and shown as sent. `quoted` is empty for status 1
and 2. An exact-input swap delivers what the market gives, so `quoted` can be
less than `owed`; A SHOULD show the person the difference.

A result that was lost is recovered with a RequestStatusQuery. When W set
`lifecycle`, the answer to a query about a swap request in state 0, 3, 4 or 5
carries `provider`, `deposit_address`, `deposit_memo`, `reference` and `quoted`
as the SwapPaymentResult does, or all five empty when W no longer holds them.
W MUST NOT answer with other values than its result carried (`quoted` as a number); A keeps the ones
it received first. They are empty in
every other state and for a payment request.

A follows the swap with the provider, by `deposit_address` and
`deposit_memo`, or by asking the recipient: a swap payment is confirmed by
the recipient, never by the ZEC leg alone.
The wallet's result says the deposit was sent, not that the recipient was
paid.

### 2.1 Namespaces without a CAIP-19 profile

For the chains below, whose namespaces have no CAIP-19 profile in the
registry [^casa], `asset` takes the form shown. Each is built only from
the chain's own network identifier and its own token standard, as the
`eip155` profile builds `erc20:` from ERC-20. These forms hold for this
version of the protocol, also after a profile for one of these
namespaces is published.

| Namespace | Chain id | Asset namespace and reference |
|---|---|---|
| `near` | `near:` and the `chain_id` NEAR's RPC `status` method returns, `near:mainnet` on mainnet | `nep141:` and the token contract's account id (NEP-141 [^nep-141]) |
| `sui` | the registry's CAIP-2 profile: `sui:mainnet` | `coin:` and the coin type of the token's `sui::coin::Coin` [^sui-coin], each `:` written `%3A` |
| `aptos` | the registry's CAIP-2 profile: `aptos:1` on mainnet | `aip21:` and the address of the fungible asset's metadata object (AIP-21 [^aip-21]) |

USDC on each of these chains is:

```
near:mainnet/nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1
sui:mainnet/coin:0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7%3A%3Ausdc%3A%3AUSDC
aptos:1/aip21:0xbae207659db88bea0cbead6da0ed00aac12edcdda169e591cd41c94180b46f3b
```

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
  A wallet that implements only the zeconnect ZIP pays only shielded
  recipients.
- **The wallet runs the swap.** A sends no Zcash address and takes no
  quote; the wallet that pays the deposit is the one that holds the
  refund and shows the quote on its own approval screen (§2 rule 6).
- **Chain-agnostic identifiers.** CAIP-2 and CAIP-19 name a token by its
  chain and its on-chain identity, so no provider's naming is part of the
  protocol and no symbol decides which token is paid (§2 rule 3). Where
  the registry has no profile, §2.1 builds the identifier from the chain's
  own token standard rather than leaving the namespace out.


# Reference Implementation

In the zeconnect repository [^zeconnect], licensed under either the MIT or
the Apache-2.0 license: `core/src/messages.rs` (`SwapPaymentRequest`,
`SwapPaymentResult`), `core/src/session.rs` (gating and request ids),
`ffi/src/lib.rs`, `dart/zeconnect_wallet`, and `diff/connect_ref.py`.


# Test Vectors

`core/examples/gen_vectors.rs` generates swap cases (wallets with and
without `swaps`, every result status), which `diff/run.sh` checks against
the Python implementation along with controls for the rules a receiver checks
on the bytes. The
published `core/tests/vectors/connect-v1.json` carries a swap request and
its result in each case whose wallet sets `swaps`.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^draft-keerthi-chandan-zeconnect]: [Draft ZIP: zeconnect: Private Post-Quantum Sessions between Apps and Zcash Wallets](CONNECT.md)

[^zeconnect]: [zeconnect reference implementation](https://github.com/zeconnect/zeconnect)

[^caip-2]: [CAIP-2: Blockchain ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-2.md)

[^caip-10]: [CAIP-10: Account ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-10.md)

[^caip-19]: [CAIP-19: Asset Type and Asset ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-19.md)

[^casa]: [Chain Agnostic namespaces registry](https://github.com/ChainAgnostic/namespaces)

[^eip-55]: [EIP-55: Mixed-case checksum address encoding](https://eips.ethereum.org/EIPS/eip-55)

[^nep-141]: [NEP-141: Fungible Token Standard](https://github.com/near/NEPs/blob/master/neps/nep-0141.md)

[^sui-coin]: [Sui framework, `sui::coin`](https://github.com/MystenLabs/sui/blob/main/crates/sui-framework/packages/sui-framework/sources/coin.move)

[^aip-21]: [AIP-21: Fungible Assets](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-021-fungible-assets.md)
