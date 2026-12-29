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

The zeconnect ZIP [^draft-keerthi-chandan-zeconnect] defines "app" (A),
"wallet" (W), "session", "WalletHello", "AppHello", `str16` and the integer
encodings. This ZIP extends and requires it. "CONNECT §n" is section n of
that ZIP; §n alone is a section of this document.

A **module** is one thing an app may ask for and a person may grant, such as
an address or a sign-in. Each module can be implemented, left out or withdrawn
without changing the others.


# Abstract

zeconnect lets an app ask a paired Zcash wallet for payments. This ZIP adds
optional modules through which an app, such as a block explorer or a shop,
asks for more: an address of its own, a sign-in, its own transactions, or the
account's history. The person grants or refuses each module separately. An app
can also pair as view only and then cannot request any payment.

The extension adds two WalletHello capability bits and message types
0x40..=0x47. A wallet that sets neither bit carries none of it.


# Motivation

On other chains an app can learn the connected account (EIP-1193
[^eip-1193], WalletConnect [^walletconnect-namespaces]), ask for a signed
sign-in message (ERC-4361 [^erc-4361]) and ask for permissions it lacks
(EIP-2255 [^eip-2255]). Without this extension, a zeconnect app never learns
an address, cannot authenticate a returning person, and can ask about a
transaction only by its id (CONNECT §6.5).

On Zcash these answers reveal what the chain hides. An address shared with
two sites links the person across them, and a history shows payments the chain
does not. So each module reveals the least that serves its use, and pairing
alone grants none.


# Requirements

- The app asks for any set of modules, and the person grants each one
  separately on the wallet.
- When both sides implement this extension, a module that one of them does
  not know is not granted, and is never a reason to refuse a request or a
  session. An app without the extension refuses a wallet that sets its bits
  (CONNECT §6.1).
- An address is distinct per session and a sign-in key per named origin, so
  neither links the person across apps that name different origins.
- No module reveals a viewing key or a spending key.
- A stronger signature scheme needs a new registry entry, not a new message
  type.
- An app can pair unable to request payments, and the wallet's pairing screen
  says so.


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

Bit 3 and bits 5..=31 are unassigned. A new module takes the next free bit and
new message types, and changes no other module.

### 2.2 Rules

The request:

- W MUST refuse an AccessRequest whose `request_id` is all zero or is that of
  an open request.
- W MUST NOT refuse an AccessRequest for naming a bit it does not implement or
  does not know. W never grants such a bit.
- An AccessRequest with `modules` = 0 asks for nothing; A uses it to learn
  `supported`. It MUST NOT show a screen. W answers at once with `granted`
  unchanged.
- For any other AccessRequest, W shows one screen. It lists each requested
  module that W supports and has not already granted, each with its own
  choice. W MUST NOT preselect any. A module the person does not choose is not
  granted. If the person declines all or dismisses the screen, W answers with
  `granted` unchanged.
- Each side holds at most 4 open AccessRequests; opening another forgets the
  oldest. A grant closes its request.

The grant:

- `granted` is the whole set the session holds, not the change. It holds only
  bits of `supported`, and only modules the session already held or the
  answered request asked for. A withdrawal (§2.3) only removes modules.
- `since` is nonzero exactly when `fullHistory` is granted, and does not change
  while `fullHistory` stays granted.
- A MUST refuse an AccessGrant that breaks either rule above, or whose
  `request_id` is neither all zero (§2.3) nor that of an open request.
- A grant lasts for the session, across rekeys (CONNECT §5.3), until the person
  withdraws the module or the session is revoked (CONNECT §5.4).

The module messages:

- A MUST NOT send a module's messages unless the latest AccessGrant holds its
  bit. W MUST refuse a module message whose bit is not granted.
- When a grant removes a module, both sides drop that module's open queries.

### 2.3 Withdrawal

The person may withdraw any granted module in the wallet's settings at any
time. W then sends an AccessGrant with an all-zero `request_id` and the
remaining set. A MUST stop sending the withdrawn module's messages; W refuses
any that A sent before it received the grant. The session stays paired even
with no module left; a Revoke ends it (CONNECT §5.4).

## 3. View-only pairing

When W set `viewOnly`, A MAY send `max_zat` = 0 in its AppHello. W's pairing
screen then says that the app cannot request payments, and W MUST refuse every
PaymentRequest (0x10) and SwapPaymentRequest (0x16) in the session. A view-only
app uses only TxStatusQuery (CONNECT §6.5) and the modules of this ZIP.

A W without `viewOnly` refuses `max_zat` = 0 (CONNECT §6.1). A does not send it
a view-only AppHello; A ends the pairing at message 1.

## 4. Module `address`

```
AddressQuery  (0x42): query_id [16]
AddressAnswer (0x43): query_id [16]
                      address  str16 (1..=512)
```

- `address` is a Unified Address with an Orchard receiver and no transparent
  receiver, encoded for the session's network (CONNECT §6.1). A receiver of
  typecode `0x04` is transparent. Receivers of other types may be present, but
  a wallet SHOULD NOT add a Sapling receiver to a new address after NU8
  (ZIP 219).
- The string is exactly the address's encoding: lowercase, with nothing before
  or after it.
- Both sides refuse any other address, including one whose only shielded
  receiver is Sapling (as for a payee, CONNECT §6.2 rule 1).
- W MUST give each session an address that it has given to no other session,
  and MUST give the same address for the life of the session. The one
  exception: if this section refuses the kept address, W replaces it once.

A receives payments to it as to any address. A sees what arrives only through
§6, §7 and, for a transaction id it names, CONNECT §6.5.

## 5. Module `signIn`

A asks the wallet to sign a statement that the person approves signing in to
an origin. Each origin has its own key (§5.2).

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

Sizes are in bytes. A new algorithm is a new row; ids are never reused. A
verifier stops accepting an algorithm by leaving it out of `algs`.

**What W answers:**

- Signed (status 0): W uses the first algorithm in `algs` that it implements.
  `alg` is nonzero and no part is empty. W joins the public key and the
  signature and splits them, in order, into parts of at most 4000 bytes, so
  that each part fits one frame (CONNECT §5.2 allows a body of 4077 bytes).
- Declined (status 1), or no accepted algorithm (status 2): one part with no
  bytes and `alg` 0.

**What A checks:** A keeps the parts of an unfinished answer with its session,
in whatever order they arrive, and checks each one on arrival.

- A MUST refuse a signed part whose `alg` is not in the request's `algs` or is
  not one A implements, and a signed part whose `bytes`, added to those already
  kept, exceed the algorithm's public key length plus signature length. So A
  keeps at most 7219 bytes of one answer (ML-DSA-87).
- A refused part is not kept and leaves the others in place.
- A joins parts 0..`parts`-1 of one `query_id`. A MUST refuse a set whose
  `alg`, `status` or `parts` differ between parts, or whose total length is
  not the public key length plus the signature length.

### 5.2 Keys

S is the wallet's seed and `account` is the ZIP 32 account the session uses.
The key comes from ZIP 32 Registered key derivation [^zip-0032] with
`ContextString` = `"zeconnect sign-in"`:

```
subtree = RegKD("zeconnect sign-in", S, ZipNumber)
acct    = CKDreg(subtree, account + 2^31, [])
(sk, _) = CKDreg(acct, alg + 2^31, str16(origin))
```

`sk` (32 bytes) is the seed ξ of the algorithm's key generation [^fips204].
Each origin and each algorithm has its own key. A site that moves to a stronger
algorithm asks for both, in two SignInRequests in one session, and links the
two public keys itself.

### 5.3 The signed statement

W signs, and A and the verifier verify, with FIPS 204 ML-DSA.Sign and
ML-DSA.Verify (the pure variant, hedged signing) [^fips204], context string
`ctx` = `"zeconnect/v1/sign-in"` (20 bytes) and message

```
M = u16(alg) || str16(origin) || nonce || u64(issued_at) || u64(expires) || public_key
```

- A MUST refuse a signed answer whose signature does not verify against its
  own request.
- Both sides MUST refuse a request whose `expires` is more than 24 hours after
  `issued_at`.
- W MUST NOT sign a request whose `expires` has passed by W's own clock, or is
  more than 24 hours and 300 s (86700 s) after it. The 300 s allow for A's
  clock running ahead, as for the offer's `expiry` (CONNECT §2).
- W shows `origin` on its approval screen, exactly as it is signed. Both sides
  MUST refuse a request whose `origin` holds a character CONNECT §6.2 rule 8
  bars.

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

- An answer covers only transactions that paid the session's §4 address and
  transactions W built for this session's payment requests.
- `in_zat` is what reached the §4 address. `out_zat` is what the requests paid.
- `since` is the session's pairing time.
- Status 1 (unread) has no entries and `next` = 0. It MUST NOT be read as an
  empty history (CONNECT §6.5, state 4).

Both sides refuse an answer in which:

- the entries are not newest first by `time` (equal times are allowed);
- a `time` is before `since`;
- a `txid` is repeated or all zero;
- `height` is set on an entry that is not mined, or missing on one that is;
- an amount is over 21,000,000 ZEC.

## 7. Module `fullHistory`

`fullHistory` uses the messages of §6 and covers every transaction of the
session's account from `since` on. The person chooses `since` on the approval
screen, and the AccessGrant carries it. `in_zat` and `out_zat` are the
account's balance changes. When both history modules are granted, answers
follow `fullHistory`.

W's approval screen for `fullHistory` MUST state that the app will see amounts
and times of every transaction from `since` on, and that it can keep them.
Every answer under `fullHistory` carries the grant's `since`; A MUST refuse one
that does not.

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

0x48..=0x4F are reserved for modules of this ZIP (CONNECT §7). CONNECT §6.4
sets the limit on open queries and says to refuse an answer to no open query.

## 9. Replacing algorithms

Each of these can be replaced without the others:

- **Session cryptography.** A stronger key agreement is a new offer version
  byte (CONNECT §2). Modules carry over unchanged.
- **Sign-in algorithms.** A new one is a new row in §5.1. Its key and signature
  together can be up to 255 × 4000 bytes.
- **Modules.** A new one is a new bit in §2.1 with new types. An old wallet
  leaves it ungranted (§2.2).


# Privacy and Security Considerations

- **What a page receives, its site can keep.** A web page can send whatever a
  module returns to its own server. The wallet's screens say what each module
  reveals, not that the app will keep it to itself.
- **Linking.** Two apps can still link a person when both hold `fullHistory`
  (both see the same transactions), when both name one origin in a
  SignInRequest, by what the person tells them, by timing, or by a payment
  between their two addresses.
- **Origins are claimed, not verified.** An AppHello carries no proof of
  origin, and a page can name any origin in a SignInRequest. A site that
  collects a sign-in for another origin and relays it there signs the person
  in at that origin. A verifier SHOULD treat a zeconnect sign-in as proof that
  the wallet's holder approved a sign-in, not as phishing-resistant
  authentication.
- **`fullHistory` is the largest grant.** Only this module shows what the
  account did outside the app. A wallet can omit it.
- **Withdrawal does not recall.** The app keeps what it already received.


# Open Issues

- `ZipNumber` in §5.2 is this ZIP's number, not yet assigned. The reference
  implementation uses 0 until then. Every sign-in key changes when the number
  is assigned.
- The pairing screen of the reference wallet package does not yet say that a
  view-only app cannot request payments (§3). A wallet that sets `viewOnly`
  shows that itself.
- Whether an origin can be verified, for example by a signed statement the
  wallet fetches from the origin, is open.
- The reference implementation is `core/src/access.rs`. A second one,
  `diff/access_ref.py`, covers the bodies, the §4 rule and the §5 keys,
  statement, signature and parts. Test vectors are in `core/tests/vectors`:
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
