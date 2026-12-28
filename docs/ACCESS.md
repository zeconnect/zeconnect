    ZIP: Unassigned
    Title: zeconnect Access Modules
    Owners: Kamal Keerthi Chandan <chandan.kvkk@gmail.com>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-12-17
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD" and "MAY" in this document are
to be interpreted as described in BCP 14 [^BCP14] when, and only when, they
appear in all capitals.

The terms "app" (A), "wallet" (W), "session", "WalletHello", "AppHello",
`str16` and the integer encodings are to be interpreted as defined in the
zeconnect ZIP [^draft-keerthi-chandan-zeconnect], which this ZIP extends and
requires. "CONNECT §n" names section n of that ZIP; §n alone names a section
of this document.

A **module** is one access capability an app may ask for and a person may
grant: an address, a sign-in, a view of history. Modules
are independent: each has its own bit, its own message types and its own
rules, and any one of them can be implemented, left out or withdrawn without
changing the others.


# Abstract

zeconnect pairs an app with a Zcash wallet and lets the app request
payments and ask what became of them. This ZIP adds optional modules through
which an app such as a block explorer, a shop or a decentralised application
asks for more: an address of its own, a sign-in identity, a view of its own
transactions or of the account's history. It also lets an app pair as view only, unable to
request any payment.

Every module is asked for, shown and granted separately, and the person may
refuse any of them. Defaults reveal the least: each app gets an address no
other app was given, a sign-in key of its own for each named origin, a history limited
to its own transactions. No module
hands over a viewing key.

The extension adds two WalletHello capability bits and message types
0x40..=0x47. A wallet that sets neither bit carries none of it.


# Motivation

Apps that connect to wallets on other chains ask for more than payments.
Through EIP-1193 [^eip-1193] and WalletConnect [^walletconnect-namespaces]
an app learns the connected account (`eth_accounts`, the `accountsChanged`
event), asks for a signed sign-in message (ERC-4361 [^erc-4361]), and asks
for permissions it lacks (EIP-2255 `wallet_requestPermissions` [^eip-2255]).
A Zcash wallet paired over zeconnect answers none of these: the app never
learns an address, cannot authenticate a returning person, and can ask about
a transaction only by naming its id (CONNECT §6.5).

On a transparent chain these answers cost little privacy that the chain has
not already given away. On Zcash they are the whole of it: an address shared
with two sites links the person across them, and a history handed to an app
is a history the chain does not reveal. So each module here reveals the
least that serves its use, and none is granted by pairing alone.

Which of these an ecosystem wants is a matter for wallets, app developers and
the community to settle. The modules are therefore specified so that each can
be adopted, deferred or dropped on its own.


# Requirements

- An app asks for any set of modules; the wallet shows each one, and the
  person grants each one separately.
- Between two sides that both implement this extension, a module that one of
  them does not know is not granted, and is never a reason to refuse a
  request or a session. An app without the extension refuses a wallet that
  sets its bits (CONNECT §6.1).
- Addresses are distinct per session and sign-in keys per named origin, so
  neither links the person across apps that name different origins.
- No module reveals a viewing key or a spending key.
- A stronger signature scheme can replace a weaker one by adding a registry
  entry, without a new message type.
- An app can pair unable to request payments, and the wallet says so on its
  pairing screen.


# Specification

## 1. Capabilities

This ZIP assigns two WalletHello capability bits (CONNECT §6.1):

| Bit | Name | Meaning |
|---|---|---|
| 6 | `access` | W takes AccessRequest (§2) and the module messages of §4..§7 for the modules it grants |
| 7 | `viewOnly` | W takes an AppHello with `max_zat` = 0 (§3) |

Either bit MAY be set without the other. A sends no message of this ZIP to a
W that did not set the bit it needs, and such a W MUST refuse one.

## 2. Asking for modules

```
AccessRequest (0x40): request_id [16]  random, fresh for each request
                      modules    u32   the modules A asks for (§2.1)
AccessGrant   (0x41): request_id [16]  the request's, or all zero (§2.3)
                      supported  u32   every module W implements
                      granted    u32   the modules now granted to this session
                      since      u64   unix seconds; fullHistory's start (§7), else 0
```

### 2.1 Module registry

| Bit | Module | Messages |
|---|---|---|
| 0 | `address` | 0x42, 0x43 (§4) |
| 1 | `signIn` | 0x44, 0x45 (§5) |
| 2 | `appHistory` | 0x46, 0x47 (§6) |
| 4 | `fullHistory` | 0x46, 0x47 (§7) |

Bit 3 and bits 5..=31 are unassigned. A new module takes the next free bit and new
message types; it changes no other module.

### 2.2 Rules

- W MUST NOT refuse an AccessRequest for naming a bit it does not implement
  or does not know. Such a bit is never granted. This is what lets a module
  be added to apps before wallets, or withdrawn from wallets before apps.
- An AccessRequest with `modules` = 0 asks for nothing and MUST NOT show a
  screen; W answers at once with `granted` unchanged. It is how A learns
  `supported`.
- Otherwise W shows one screen listing each requested module that it
  supports and that is not already granted, each with its own choice, and
  MUST NOT preselect any. Modules the person did not choose are not granted.
  Declining every module, or dismissing the screen, answers with `granted`
  unchanged.
- `granted` is always the whole set held by the session, not the change.
  Grants last for the session (across rekeys, CONNECT §5.3) until the person
  withdraws one or the session is revoked (CONNECT §5.4).
- A MUST NOT send a module's messages unless the latest AccessGrant holds
  its bit; W MUST refuse a module message whose bit is not granted.
- W MUST refuse an AccessRequest whose `request_id` is all zero or is that
  of an open request.
- `granted` holds only bits of `supported`, and only modules the session
  already held or the answered request asked for: a grant never adds a
  module nobody asked for, and a withdrawal (§2.3) only narrows. While
  `fullHistory` stays granted its `since` does not change. `since` is
  nonzero exactly when `fullHistory` is granted. A MUST refuse an
  AccessGrant that breaks any of these, or whose `request_id` is neither all
  zero (§2.3) nor that of an open request.
- Each side holds at most 4 open AccessRequests; opening another forgets
  the oldest. A grant closes its request.
- When a grant removes a module, both sides drop that module's open
  queries.

### 2.3 Withdrawal

The person may withdraw any granted module from the wallet's settings at any
time. W then sends an AccessGrant with an all-zero `request_id` and the
remaining set. A MUST stop sending the withdrawn module's messages; any it
sent before receiving the grant are refused. Withdrawing every module leaves
the session paired; withdrawing the session is a Revoke (CONNECT §5.4).

## 3. View-only pairing

With W's `viewOnly` bit set, A MAY send `max_zat` = 0 in its AppHello. W's
pairing screen then says that the app cannot request payments, and W MUST
refuse every PaymentRequest (0x10) and SwapPaymentRequest (0x16) in the
session. A view-only app uses CONNECT §6.5 TxStatusQuery and the modules of this ZIP
only. A W without `viewOnly`
refuses `max_zat` = 0 as CONNECT §6.1 already requires, and A does not send
a view-only AppHello to such a W: it ends the pairing at message 1.

## 4. Module `address`

```
AddressQuery  (0x42): query_id [16]
AddressAnswer (0x43): query_id [16]
                      address  str16 (1..=512)
```

`address` is a Unified Address with an Orchard receiver and no transparent
receiver, encoded for the session's network (CONNECT §6.1); receivers of
other types may be present, except that a wallet SHOULD NOT add a Sapling
receiver to a new address after NU8 (ZIP 219). A Unified Address whose only shielded receiver
is Sapling is refused, as it is as a payee (CONNECT §6.2 rule 1). Both
sides refuse any other address. A receiver of typecode `0x04` is transparent
(CONNECT §6.1). The string is exactly the address's encoding: lowercase, with
nothing before or after it. W MUST give each session an address that it
has given to no other session, and MUST give the same address for the life of
the session, unless the kept address is one this section refuses, which W
replaces once. A receives payments to it as to any address; what arrives is
visible to A only through §6, §7 and, for a transaction id it names, CONNECT
§6.5.

## 5. Module `signIn`

A asks the wallet to sign a statement that the person approves signing in to
an origin. The key that signs is derived for that origin alone (§5.2), so the
same person shows a different public key for each origin named.

```
SignInRequest (0x44): query_id  [16]
                      origin    str16 (8..=256)  an origin under CONNECT §2's URL rule; §5.3
                      nonce     [32]             chosen by the verifier
                      issued_at u64              unix seconds
                      expires   u64              unix seconds, after issued_at
                      algs      u16 count (1..=8) || count × u16   accepted algorithms, preferred first; nonzero, distinct
SignInPart    (0x45): query_id  [16]
                      status    u8               0 signed, 1 declined, 2 no accepted algorithm
                      alg       u16              the algorithm used; 0 unless status 0
                      part      u8               0..=parts-1
                      parts     u8               1..=255
                      bytes     u16 count || count × u8   this part of public_key || signature
```

### 5.1 Algorithms

| Id | Algorithm | Public key | Signature |
|---|---|---|---|
| 0x0001 | ML-DSA-44 [^fips204] | 1312 | 2420 |
| 0x0002 | ML-DSA-65 [^fips204] | 1952 | 3309 |
| 0x0003 | ML-DSA-87 [^fips204] | 2592 | 4627 |

Sizes are in bytes. W uses the first algorithm in `algs` that it implements;
if none, it answers status 2 in one part with no bytes. A decline is status
1, likewise one part with no bytes; both have `alg` 0. A signed answer has a
nonzero `alg` and no empty part. An algorithm is added
by a new row; ids are never reused. A verifier stops accepting an algorithm
by leaving it out of `algs`.

The public key and signature are sent concatenated and split into parts of
at most 4000 bytes each, in order, so that every part fits one frame
(CONNECT §5.2 allows a body of 4077 bytes). A reassembles parts
0..`parts`-1 of one `query_id`, in whatever order they arrive, and MUST
refuse a set whose `alg`, `status` or `parts` differ between parts, or whose
total length is not the algorithm's public key length plus signature length.

A keeps the parts of an unfinished answer with its session, so it checks each
one as it arrives. It MUST refuse a signed part whose `alg` is not in the
request's `algs` or not one A implements, and one whose `bytes`, added to
those of the parts already kept, exceed the algorithm's public key length plus
signature length. A refused part is not kept and leaves the others in place.
What A keeps of one answer is thus at most a key and a signature, 7219 bytes
for ML-DSA-87.

### 5.2 Keys

Let S be the wallet's seed and `account` the ZIP 32 account the session
uses. Using ZIP 32 Registered key derivation [^zip-0032] with
`ContextString` = `"zeconnect sign-in"`:

```
subtree = RegKD("zeconnect sign-in", S, ZipNumber)
acct    = CKDreg(subtree, account + 2^31, [])
(sk, _) = CKDreg(acct, alg + 2^31, str16(origin))
```

`sk` (32 bytes) is the seed ξ of the algorithm's key generation [^fips204].
Each origin and each algorithm thus has its own key. A site that moves to a
stronger algorithm asks for both, in two SignInRequests in one session, and
links the two public keys itself: both answers arrive over the same session.

### 5.3 The signed statement

W signs, and A and the verifier verify, with FIPS 204 ML-DSA.Sign and
ML-DSA.Verify (the pure variant, hedged signing) [^fips204], context string
`ctx` = `"zeconnect/v1/sign-in"` (20 bytes) and message

```
M = u16(alg) || str16(origin) || nonce || u64(issued_at) || u64(expires) || public_key
```

A MUST refuse a signed answer whose signature does not verify against its
own request.

Both sides MUST refuse a request whose `expires` is more than 24 hours after
`issued_at`. W MUST NOT sign one whose `expires` has passed by W's own clock,
or is more than 24 hours and 300 s (86700 s) after it: `issued_at` is A's
word, and 300 s is how far A's clock may run ahead, as for the offer's
`expiry` (CONNECT §2).

W shows `origin` on its approval screen. Both sides MUST refuse a request whose
`origin` holds a character CONNECT §6.2 rule 8 bars: the string shown is the
string signed, so W cannot remove one from what it shows.

## 6. Module `appHistory`

```
HistoryQuery  (0x46): query_id [16]
                      cursor   u64   0 for the newest; else a next_cursor W returned
HistoryAnswer (0x47): query_id [16]
                      status   u8    0 read, 1 unread
                      since    u64   unix seconds; the earliest time this answer can reach
                      next     u64   cursor of the following page; 0 when there is none
                      entries  u16 count (0..=60) || count × entry, newest first
entry               = txid     [32]  explorer byte order
                   || state    u8    0 mined, 1 waiting, 2 expired (CONNECT §6.5)
                   || height   u32   block height; state 0 only
                   || time     u64   unix seconds W first saw the transaction
                   || in_zat   u64   zatoshi this transaction paid to what the module covers
                   || out_zat  u64   zatoshi this transaction paid from what the module covers
```

Under `appHistory` an answer covers only transactions that paid the session's
§4 address, and transactions W built for this session's payment requests;
`in_zat` is what reached the §4 address and `out_zat` what the requests paid.
`since` is the session's pairing time. Status 1 (unread) has no entries, has
`next` = 0, and MUST NOT be read as an empty history (CONNECT §6.5, state 4).

Both sides refuse an answer whose entries are not newest first by `time`
(equal times allowed) or have a `time` before `since`, repeat a `txid` or
have an all-zero one, set `height` other than exactly when mined, or carry
an amount over 21,000,000 ZEC.

## 7. Module `fullHistory`

`fullHistory` uses the messages of §6 and covers every transaction of the
session's account from `since` on, which the person chooses on the approval
screen and the AccessGrant carries. `in_zat` and `out_zat` are the account's
balance changes. When both `appHistory` and `fullHistory` are granted,
answers follow `fullHistory`.

W's approval screen for `fullHistory` MUST state that the app will see
amounts and times of every transaction from `since` on, and that it can keep
them. Every answer under `fullHistory` carries the grant's `since`; A MUST
refuse one that does not.

## 8. Type registry

| Type | Name | Direction |
|---|---|---|
| 0x40 | AccessRequest | A → W, only if W set `access` |
| 0x41 | AccessGrant | W → A |
| 0x42 | AddressQuery | A → W, `address` granted |
| 0x43 | AddressAnswer | W → A |
| 0x44 | SignInRequest | A → W, `signIn` granted |
| 0x45 | SignInPart | W → A |
| 0x46 | HistoryQuery | A → W, `appHistory` or `fullHistory` granted |
| 0x47 | HistoryAnswer | W → A |

0x48..=0x4F are reserved for modules of this ZIP. Queries follow CONNECT §6.4
for open-query limits and for refusing an answer to no open query.

## 9. Replacing algorithms

Three layers can each be replaced without the others:

- **Session cryptography.** CONNECT's offer version byte (CONNECT §2) fixes
  the handshake and frame format. A stronger key agreement is a new version
  byte; modules carry over unchanged.
- **Sign-in algorithms.** A new row in §5.1. Keys are derived per
  algorithm (§5.2), and answers span frames (§5.1), so a scheme of any key
  and signature size up to 255 × 4000 bytes fits.
- **Modules.** A new bit in §2.1 with new types; an old wallet leaves it
  ungranted (§2.2).


# Privacy and Security Considerations

- **What a page receives, its site can keep.** zeconnect protects data in
  transit. An app that is a web page can send whatever a module returns to
  its own server. The wallet's screens say what each module reveals, not
  that the app will keep it to itself.
- **Linking.** `address` and `signIn` return values distinct per session and
  per origin. Two apps can still link a person when both hold
  `fullHistory`, which shows both the same transactions, when both name one
  origin in a SignInRequest, by what the person tells them, by timing, or by
  a payment between the two addresses.
- **Origins are claimed, not verified.** W cannot learn which site an app
  is: an AppHello carries no proof of origin, and a page can name any
  origin in a SignInRequest. A site that collects a sign-in for another
  origin and relays it there signs the person in at that origin. A verifier
  SHOULD treat a zeconnect sign-in as proof that the wallet's holder
  approved a sign-in, not as phishing-resistant authentication.
- **`fullHistory` is the largest grant.** It is the only module that shows
  what the account did outside this app. It has its own bit so that a
  wallet can omit it entirely.
- **Withdrawal does not recall.** Withdrawing a module stops future answers;
  what the app already received stays with it.


# Open Issues

- `ZipNumber` in §5.2 is this ZIP's number, not yet assigned. The reference
  implementation uses 0 until then; every sign-in key changes when the
  number is assigned.
- The pairing screen of the reference wallet package does not yet say that a
  view-only app cannot request payments (§3). A wallet that sets `viewOnly`
  shows that itself.
- CONNECT §6.1 and §7 reserve capability bits 6 and 7 and types
  0x40..=0x4F for this extension; their meaning is defined here.
- Whether an origin can be verified, for example by a signed statement the
  wallet fetches from the origin, is open.
- The reference implementation is `core/src/access.rs`; `diff/access_ref.py`
  is a second one, of the bodies, the §4 rule and the §5 keys, statement,
  signature and parts. Test vectors are in `core/tests/vectors`:
  `acvp-mldsa.json` and `zip32-registered.json`.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^draft-keerthi-chandan-zeconnect]: [Draft ZIP: zeconnect: Private Post-Quantum Sessions between Apps and Zcash Wallets](CONNECT.md)

[^eip-1193]: [EIP-1193: Ethereum Provider JavaScript API](https://eips.ethereum.org/EIPS/eip-1193)

[^eip-2255]: [EIP-2255: Wallet Permissions System](https://eips.ethereum.org/EIPS/eip-2255)

[^erc-4361]: [ERC-4361: Sign-In with Ethereum](https://eips.ethereum.org/EIPS/eip-4361)

[^walletconnect-namespaces]: [WalletConnect Sign: Namespaces](https://specs.walletconnect.com/2.0/specs/clients/sign/namespaces)

[^zip-0032]: [ZIP 32: Shielded Hierarchical Deterministic Wallets, Specification: Registered key derivation](https://zips.z.cash/zip-0032)

[^fips204]: [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://doi.org/10.6028/NIST.FIPS.204)
