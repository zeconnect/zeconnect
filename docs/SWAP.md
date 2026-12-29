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

The zeconnect ZIP [^draft-keerthi-chandan-zeconnect] defines "app" (A),
"wallet" (W), "session", "WalletHello" and "AppHello". This ZIP extends and
requires it. "CONNECT §n" is section n of that ZIP; §n alone is a section of
this document.

Paths such as `core/src/messages.rs` are files in the reference
implementation [^zeconnect].


# Abstract

This ZIP is an optional extension of zeconnect
[^draft-keerthi-chandan-zeconnect]. With it, an app asks its paired wallet to
pay someone in another asset on another chain, such as USDC on Base, through
a cross-chain swap. The app names the ZEC to send, the asset, the recipient's
address and an optional label. The wallet chooses the provider, shows the
quote for approval, pays the ZEC deposit in one transaction, and returns what
the app needs to follow the swap.

The extension adds message types 0x16 and 0x17, used only with a wallet that
sets the WalletHello capability `swaps`. Unlike every other zeconnect
payment, a swap is not private (§3).


# Motivation

A payment can be due in an asset other than ZEC. The wallet holds the keys
and the refund address, so the wallet runs the swap.

A swap deposit is a transparent output, but the zeconnect ZIP pays only
Orchard receivers (CONNECT §6.2 rule 1). Swaps are therefore a separate
document: a wallet that leaves `swaps` unset stays shielded-only.


# Privacy Implications

A swap is the only way a paired wallet pays a transparent output, and that
payment loses the privacy zeconnect otherwise keeps. §3 says what the public,
the provider and the app learn.

**Trust assumption.** The provider delivers what it quoted. Nothing in this
ZIP proves delivery. Only the recipient can confirm a swap payment; the ZEC
deposit alone never does.


# Requirements

- The app names only the amount of ZEC, the asset and the recipient. It sends
  no Zcash address and takes no quote (§2).
- The wallet chooses the provider, holds the refund and shows the quote for
  approval (§2 rules 5 and 6).
- Assets, chains and recipients have CAIP-19, CAIP-2 and CAIP-10 names, never
  a provider's (§2 rule 3, §2.1).
- The recipient is paid exactly the token the app named, never another token
  with the same symbol (§2 rule 3).
- The app can follow the swap, and never takes a sent deposit for a
  delivered payout (§2, Result).
- A wallet without this extension carries no swap (§1, §2 rule 1).
- Swap requests and payment requests share request ids, request codes and
  status queries (§2 rule 7).


# Specification

## 1. Capability

WalletHello bit 4, `swaps` (CONNECT §6.1), says that the wallet takes
SwapPaymentRequests. A wallet that does not implement this document MUST
leave it unset. CONNECT §7 registers types 0x16 and 0x17 for this document.

## 2. Swap payment (A → W type 0x16, W → A type 0x17)

The wallet sends ZEC to a provider's deposit address, and the provider
delivers the asset to the recipient. The deposit address comes from the
wallet's provider, never from A, so CONNECT §6.2 rule 1 is unaffected.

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

The sender follows these rules; the receiver checks them again before it
shows anything:

1. **Gated.** A MUST send 0x16 only to a wallet whose WalletHello set
   `swaps`. A wallet that did not set it MUST refuse one.
2. **Amount.** `zat` is 1..=`max_zat` (CONNECT §6.1 AppHello). It is what the
   deposit sends, without the fee, and it is the amount A records.
3. **Asset by its chain-agnostic identifier.**
   - `asset` is a CAIP-19 [^caip-19] asset type without an asset ID:
     `namespace:reference/asset_namespace:asset_reference`, at most 179
     bytes. `namespace:reference` is the CAIP-2 [^caip-2] chain id.
   - `namespace` and `asset_namespace` are 3..=8 characters from
     `[-a-z0-9]`. `reference` is 1..=32 from `[-_a-zA-Z0-9]`.
     `asset_reference` is 1..=128 from `[-.%a-zA-Z0-9]`.
   - `recipient` is a CAIP-10 [^caip-10] `account_address`, 1..=128
     characters from `[-.%a-zA-Z0-9]`.
   - In `asset_reference` and `recipient`, `%` appears only in an escape: `%`
     and two upper-case hexadecimal digits, for one byte of the UTF-8 form.
     Only a byte outside `[-.a-zA-Z0-9]` is escaped (`_` is `%5F`, `:` is
     `%3A`). The decoded bytes are UTF-8. The wallet decodes both fields
     before using them.
   - `asset_namespace` and `asset_reference` follow the CAIP-19 profile of
     the chain's namespace in the Chain Agnostic namespaces registry
     [^casa], or §2.1 for the namespaces it lists. The wallet MUST refuse an
     asset in any other namespace (status 2).
   - The wallet MUST refuse the request (status 2) unless `asset` matches
     exactly one of its provider's assets. Every part is compared exactly,
     except an `eip155` asset reference: that hexadecimal address is compared
     without ASCII case, because its case is an EIP-55 [^eip-55] checksum. A
     symbol is not enough: many tokens share one.
4. **Label.** A non-empty `label` follows CONNECT §6.2 rule 8: 1..=96 bytes
   and the same characters. It is A's claim. The wallet shows it beside the
   recipient, never in its place.
5. **Exact input.** A wallet that accepts the request MUST take a quote that
   sends exactly `zat`, delivers `asset` to `recipient` and refunds only to an
   address of the wallet's own account. It MUST pay the deposit in one
   transaction whose only outputs are the deposit (exactly `zat`), change to
   its own account and the zero-value outputs that pad a shielded bundle.
   - The wallet does not use a quote whose deposit needs a memo: a
     transparent output carries none.
   - An address with a memo, tag or other destination field (a CAIP-10
     profile may define one) is paid with that field. An address with a
     checksum, such as an EIP-55 mixed-case address, passes it.
   - A wallet that cannot do all this MUST refuse the whole request
     (status 2) and pays nothing in its place. Examples: no provider carries
     the asset; the asset is on a Zcash chain (ZEC is paid by a CONNECT §6.2
     payment, to an Orchard receiver); the recipient is not an address on the
     asset's chain, fails its checksum or has a part that cannot be
     delivered; the provider quotes another amount.
6. **Shown before approval.** The wallet's approval screen MUST show:
   - the recipient and the label;
   - the asset and its chain, by the wallet's own name for the asset, never a
     name from A;
   - `zat`, the provider and the deposit address;
   - what the provider quotes the recipient receives, with `owed` beside it
     as A's figure when A gave one;
   - that the deposit and the payout are each visible on their own chain.

   W MUST NOT pay a deposit after the deadline in its quote.
7. **Request ids** are shared with CONNECT §6.2: one id space, one duplicate
   rule, one pending limit. Like a payment request, a swap request has a
   request code (CONNECT §6.2.1), can be asked about (CONNECT §6.4; the txid
   is the deposit's), expires and can be withdrawn (CONNECT §6.7). W answers
   it with a SwapPaymentResult.

The wallet drops a request without a result (CONNECT §6.3) when the request:

- fails rule 1, 2, 4 or 7;
- breaks the grammar of rule 3 in `asset` or `recipient`;
- breaks the grammar of `owed` (Amounts, below), or has an `expires` of 0.

If the request passes these checks but the wallet cannot serve it, the wallet
answers status 2.

**Result.** The CONNECT §6.3 status table, the in-doubt rule (a wallet in
doubt reports 3) and the txid rules apply unchanged. A MUST refuse a
SwapPaymentResult for a request that was not a SwapPaymentRequest, and a
PaymentResult for one that was.

- Status 0 and 3: `provider` and `deposit_address` are not empty. A needs both
  to follow the swap.
- Status 1 and 2: `provider`, `deposit_address`, `deposit_memo`, `reference`
  and `quoted` are empty.
- `provider`, `deposit_address`, `deposit_memo` and `reference` are printable
  ASCII (`0x21..=0x7E`) when not empty.

**Unknown deposit.** When W ends the session (CONNECT §5.4) in doubt about a
swap whose deposit it can no longer name, it answers 3 with `provider` and
`deposit_address` both `unknown`. A deposit may then have been sent.
A MUST NOT ask a provider about it.

**Amounts.** `owed` and `quoted` are decimal amounts in whole units of
`asset`: one or more digits, with no leading zero before another digit, then
optionally `.` and one or more digits. At least one digit is not zero. They
are compared as numbers (`1` and `1.00` are equal) and shown as sent. A swap
delivers what the market gives, so `quoted` can be less than `owed`; A SHOULD
show the person the difference.

**Lost result.** A recovers a lost result with a RequestStatusQuery. When W
set `lifecycle`, the answer about a swap request in state 0, 3, 4 or 5 carries
`provider`, `deposit_address`, `deposit_memo`, `reference` and `quoted` as the
SwapPaymentResult does, or all five empty when W no longer holds them. They
are empty in every other state and for a payment request. W MUST NOT answer
with other values than its result carried (`quoted` compared as a number). A
keeps the values it received first.

**Following the swap.** A asks the provider, by `deposit_address` and
`deposit_memo`, or asks the recipient. Status 0 says that the deposit was sent;
only the recipient confirms that the payment arrived.

### 2.1 Namespaces without a CAIP-19 profile

The registry [^casa] has no CAIP-19 profile for the namespaces below, so
`asset` takes the form shown. Each form uses only the chain's own network
identifier and its own token standard. These forms hold for this version of
the protocol, even after a profile for one of the namespaces is published.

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

- **On chain.** The deposit is a transparent output on the Zcash chain, and
  the payout is public on its own chain. With a public quote, anyone can match
  the deposit to the payout.
- **The provider** learns the amount, the recipient and the time.
- **The app** has only the wallet's word for the provider, the deposit address
  and the reference. If the app follows the swap with the provider, its
  queries name the deposit address and so identify the swap to the provider.
- **Delivery.** The wallet's result says that the deposit was sent, not that
  the recipient was paid (§2, Result).


# Rationale

- **A separate document.** A wallet that implements only the zeconnect ZIP
  pays only shielded recipients.
- **The wallet runs the swap.** The wallet that pays the deposit also holds
  the refund and shows the quote (§2 rule 6).
- **Chain-agnostic identifiers.** CAIP-2 and CAIP-19 name a token by its chain
  and its on-chain identity, so no provider's name and no symbol decides which
  token is paid. Where the registry has no profile, §2.1 uses the chain's own
  token standard.


# Reference Implementation

In the zeconnect repository [^zeconnect], under the MIT or the Apache-2.0
license, at your option: `core/src/messages.rs` (`SwapPaymentRequest`,
`SwapPaymentResult`), `core/src/session.rs` (gating and request ids),
`ffi/src/lib.rs`, `dart/zeconnect_wallet`, and `diff/connect_ref.py`.


# Test Vectors

- `core/examples/gen_vectors.rs` generates swap cases: wallets with and
  without `swaps`, and every result status.
- `diff/run.sh` checks them against the Python implementation. It also runs
  controls for the rules a receiver checks on the bytes.
- `core/tests/vectors/connect-v1.json` has a swap request and its result in
  each case whose wallet sets `swaps`.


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
