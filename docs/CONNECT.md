    ZIP: Unassigned
    Title: zeconnect: Private Post-Quantum Sessions between Apps and Zcash Wallets
    Owners: Kamal Keerthi Chandan <chandan.kvkk@gmail.com>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-11-25
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be
interpreted as described in BCP 14 [^BCP14] when, and only when, they appear in
all capitals.

"Refused" means the receiver does not act on the input. Where a refusal has an
answer, the section names it.

The terms below are to be interpreted as follows:

- **App (A):** The program that asks for payments. It never holds spending keys.
- **Wallet (W):** The program that holds the keys, shows its own approval
  screen, and builds, proves, signs and broadcasts.
- **Offer:** The text A shows W once, by camera, OS intent or link (§2).
- **Directory:** The mailbox server that stores fixed-size frames by id (§3).
- **Relay:** The Oblivious HTTP relay in front of the directory (§3.1).
- **Epoch:** The keys between two rekeys of a session (§5).

The offer version byte `0x03` (§2) is the only version identifier. The `0x01` in
each frame's associated data (§5.2), the text prefix `zeconnect1:` (§2) and the
`zeconnect/v1/` labels are constants.

§n is a section of this document. "SWAP §n" is a section of the swap extension
[^draft-keerthi-chandan-zeconnect-swaps]. Sections of other documents carry the
document's name.

File paths such as `core/` or `model/connect.pv` are in the reference
implementation repository [^zeconnect] (see [Reference Implementation](#reference-implementation)).


# Abstract

zeconnect lets an app that holds no Zcash key ask a Zcash wallet for shielded
payments and learn what became of them.

The app shows a one-time offer, as a QR code or, on the same device, through an
Android intent or an iOS Universal Link. The two run a handshake that follows
the post-quantum Noise pattern pqNK over the X-Wing hybrid KEM (X25519 and
ML-KEM-768). The person confirms the pairing by comparing a six-digit code or,
on one device, by approving it in the wallet.

The app then sends ZIP 321 [^zip-0321] payment requests, and the wallet returns
results and status. One request can pay several recipients in one shielded
transaction. The wallet alone approves, builds, proves, signs and broadcasts. It
pays only Orchard receivers, into the Ironwood pool. An optional extension,
`docs/ACCESS.md` in the reference implementation repository [^zeconnect], lets an
app ask for an address, a sign-in or a view of transactions.

Messages are end-to-end encrypted frames of 4096 bytes. A mailbox directory
holds them, reached through an Oblivious HTTP relay. When different parties run
the two, neither sees both a client's address and its mailbox ids. Both still
observe timing.


# Motivation

An app that makes a ZIP 321 [^zip-0321] URI does not learn whether, how or in
which transaction it was paid. To find out, it must hold a viewing key, which
reveals far more than one payment, or ask the person to copy a transaction id.
zeconnect returns the outcome to the app over a private session.


# Privacy Implications

This section is an overview. §8 states the limits in detail.

**Trust assumptions.**

- The offer channel (camera, OS intent, Universal Link) is trusted for pairing.
- Different parties operate the relay and the directory, and do not share their
  records.
- The wallet's device is trusted with the keys and the approval screen. A
  compromised app can ask for a payment but cannot make one without the person's
  approval on the wallet.

**What each party learns.**

- **Directory.** It sees fixed-size frames under single-use ids, and the time of
  each PUT, GET and DELETE. It cannot link two frames of a session by their ids,
  but it can by timing. It cannot tell message types apart by size, but it can
  recognise a handshake message-1 frame. It learns no client address.
- **Relay.** It sees each client's address, the time of each request, and that
  the request is for this directory. A browser also sends it the page's site. It
  sees no mailbox id and no frame.
- **Offer channel.** Whoever sees the offer before the wallet uses it can pair
  with the app in the wallet's place. The confirmation code exposes this only
  when the person compares the two codes.
- **The paired app.** It learns the results of its requests. For any transaction
  id it names, it learns whether that transaction is in the wallet's history and
  what it added to the account used for the session. An app that hands the
  wallet an offer learns the wallet's name, network and capabilities before the
  person confirms.
- **The chain.** The wallet chooses how to fund a transaction. Notes spent from
  another pool make the amount that crosses public [^zip-0318]. A transaction's
  number of Actions is public, and one that pays n recipients has at least n
  outputs. The chain and each payee therefore see an upper bound on how many
  people a request paid. Only the optional swap extension
  [^draft-keerthi-chandan-zeconnect-swaps] makes a paired wallet pay a
  transparent output.
- **Quantum adversary.** Session keys, rekeys and Oblivious HTTP all use X-Wing.
  Traffic recorded today stays confidential while ML-KEM-768 holds. The payment
  on chain has only the protection of Zcash's own cryptography.


# Requirements

- The app needs no Zcash key, neither spending nor viewing (§6.2, §6.3).
- The app learns the outcome of each request, or that it is in doubt (§6.3,
  §6.4, §6.5).
- One request pays several recipients in one shielded transaction, and never
  travels as a plain `zcash:` URI (§6.2 rules 4, 5, 9 and 10).
- Only Orchard receivers are paid, never Sapling, transparent or TEX ones (§6.2
  rules 1, 7 and 9).
- Pairing takes one offer and no account (§2, §2.1, §2.2).
- The person confirms each pairing, which exposes a party that saw or replaced
  the offer (§2.2, §4.4, §4.5; limits in §8).
- Recorded traffic stays confidential against a future quantum adversary.
  Authentication uses no classical-only signature (§1, §4, §5.3).
- If a device's saved state is later compromised, traffic of the epochs before
  the last completed rekey stays secret, except frames still unread. Traffic of
  the current epoch does not (§4.5, §5.3, §8).
- When different parties run the relay and the directory, no single server
  learns both a client's address and its mailbox ids (§3, §3.1, §5.2).
- The two sides need not be online at the same time. Within the directory's
  retention period, a lost answer, a crash or a repeated fetch neither loses nor
  duplicates a message (§3, §5.2, §5.3).
- One version identifier fixes the offer, the handshake and the frame format.
  Capabilities add message types and fields inside a session (§2, §6.1, §7).


# Specification

## 1. Primitives

| Name | Definition | Sizes (bytes) |
|---|---|---|
| `KEM` | X-Wing, draft-connolly-cfrg-xwing-kem-11 [^xwing] (X25519 + ML-KEM-768) | sk 32 (seed), pk 1216, ct 1120, ss 32 |
| `H(x)` | SHA-256 | 32 |
| `HKDF(salt, ikm, info, L)` | HKDF-SHA256, RFC 5869 [^rfc5869] | L |
| `AEAD(k, n, ad, pt)` | ChaCha20-Poly1305, RFC 8439 [^rfc8439], nonce = 4 zero bytes <code>&#124;&#124;</code> u64(n) | tag 16 |

`KEM` encapsulation and decapsulation fail when the X25519 shared secret is all
zero (a small-order X25519 point, RFC 7748 §6.1 [^rfc7748]). Draft-11 itself
does not check this. The message carrying it MUST be refused.

While the saving rules of §3 are kept, no (key, nonce) pair is used twice.
Session and message-0 keys seal one message each, with n = 0. Handshake keys use
the counter in §4.

`u16`, `u32`, `u64` are big-endian. `LABEL` strings are ASCII without a
terminator. `||` is concatenation.

## 2. Roles and the pairing offer

A creates a pairing:

1. `psk` = 32 random bytes.
2. `(skA, pkA)` = `KEM.KeyGen()`, fresh for this pairing only.
3. `commit` = `H("zeconnect/v1/commit" || pkA)`.

The **offer** is:

```
offer = 0x03                      version
     || psk            [32]
     || commit         [32]
     || expiry         u64        unix seconds; W MUST refuse after this
     || relay          str        mailbox directory base URL (URL rule below)
     || ohttp_relay    str        Oblivious HTTP relay resource for the
                                  directory's gateway (§3.1; URL rule below)
     || keys_hash      [32]       H("zeconnect/v1/ohttp-keys" || keys), keys
                                  the gateway's application/ohttp-keys body
     || app_name       str        display only, not authenticated
str   = u8 length || UTF-8 bytes  (length 1..=200; empty and invalid UTF-8 MUST be refused)
```

A version other than 0x03 MUST be refused. Trailing bytes after `app_name` MUST
be refused. `app_name` is what A calls itself before the handshake. It is not
compared with the `app_name` of the AppHello (§6.1), which has its own limit.

**URL rule**, for `relay` and `ohttp_relay`:

- The scheme is `https://`, in lower case. Development builds MAY also accept
  `http://`.
- The host is not empty. An optional port is one to five digits in 1..=65535.
- There is no userinfo, backslash, whitespace or control character.
- `relay` is also an origin: no path, query or fragment, not even a lone `/`.
  The paths `/m/…` (§3) and `/.well-known/ohttp-gateway` (§3.1) are appended to
  it.
- `ohttp_relay` is the full URL to which a client without a relay of its own
  POSTs (§3.1). A fragment in it is not sent.

**Offer text.** A passes the offer as `zeconnect1:` followed by base64url of
`offer` without padding, in a QR code (cross device) or in a Universal Link or
explicit intent (same device, §2.1). The unused low bits of the last character
are zero (RFC 4648 §3.5 [^rfc4648]). Other text is refused.

The text is 181..=955 ASCII characters: the 11-character prefix and 170..=944
characters of `A-Z a-z 0-9 - _`, for an `offer` of 127..=708 bytes. The shortest
URL is 9 bytes: `https://` and a one-byte host. No base64url text has a length
of 1 modulo 4.

**Lifetime.** Whoever holds the offer can complete the pairing until A accepts
the first valid message 1 or the offer expires.

- A MUST accept at most one message 1 per offer.
- `expiry` MUST be 1..=300 s after creation.
- W MUST refuse an offer whose `expiry` is more than 600 s after its own clock
  (300 s of lifetime and 300 s by which A's clock may run ahead).
- After `expiry` by its own clock, A MUST refuse message 1, and W messages 0 and 2.

### 2.1 Same-device handoff

On one phone, A hands W the offer text directly instead of showing a QR code.
The operating system delivers it to the one wallet A names.

**Which wallets.** A ships a registry with each wallet's display name, Android
application id, iOS link prefix (below), and whether it takes the pairing of
§2.2. The wallet publishes these values. A MUST NOT learn a package or a host
from the network, from an offer, from a peer, or by querying the device for apps
that declare the action below. Any installed app can declare it and would
receive the offer.

**Android: explicit intent.**

| Field | Value |
|---|---|
| action | `zeconnect.action.PAIR` |
| package | the wallet's application id, from the registry |
| extra `zeconnect.extra.OFFER` | the offer text, a `String` |
| data, type, other extras | none |

- A MUST set the wallet's package (`Intent.setPackage` [^android-intent]) or
  component (`Intent.setComponent`) and start it with `startActivity`.
- A MUST NOT send the offer in an intent without a package or component, in a
  broadcast, in a chooser, on the clipboard, or in the intent's data URI.
- A declares the action in its manifest's `<queries>`
  [^android-package-visibility]
  (`<intent><action android:name="zeconnect.action.PAIR"/></intent>`), which
  `resolveActivity` needs on Android 11 and later. When the intent resolves to
  nothing, A does not start it and says that the wallet is not installed.
- W declares an activity with `android:exported="true"` and an intent filter for
  the action and the category `android.intent.category.DEFAULT`.
- Any installed app can send W this action. W reads the extra only as a `String`
  and checks, before the core reads it, that it is an offer text (§2) or exactly
  `wake_text` (§2.2). Otherwise W does not pair and shows its connect screen
  with a refusal.
- The activity starts in A's task. A W that keeps one running instance forwards
  the offer to it in W's own task, for example from a non-UI activity that
  starts W's main activity with
  `FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_SINGLE_TOP` and finishes. Otherwise a
  second copy of W inside A's task receives the offer.
- W MAY start the handshake (§4) when a valid offer arrives, without a further
  tap. The sender of the intent then reads W's WalletHello (§6.1) before the
  person has confirmed. Until the person confirms the code of §4.4, W stores
  nothing and accepts no request.

**iOS: Universal Link.**

```
link = link_prefix || "#" || offer_text
link_prefix = "https://" host path        declared by the wallet
host = label *( "." label )                no port, no userinfo
label = 1*63( a-z / 0-9 / "-" ), not starting or ending with "-"
path = 1*( "/" 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" ) )
```

For example `https://wallet.example/zeconnect/pair#zeconnect1:AQ…`.

- The offer travels in the fragment, which a browser does not send to a web
  server (RFC 3986 §3.5 [^rfc3986], RFC 9110 §7.1 [^rfc9110]). A MUST NOT
  percent-encode it. W MUST refuse a fragment that is not exactly an offer text
  or `wake_text` (§2.2).
- W's entitlement lists `applinks:<host>`, and
  `https://<host>/.well-known/apple-app-site-association`
  [^apple-universal-links] (served over https, no redirects) lists W's app id
  with a component matching `path`. A MUST NOT offer the iOS form for a wallet
  until both are in place.
- A opens the link only as a Universal Link (`UIApplication.open(_:options:)`
  [^apple-open-url] with `universalLinksOnly`), never in Safari. On a `false`
  completion, A says that the wallet is not installed or has not claimed the
  link.
- Opened any other way while W is not installed, the link loads
  `https://<host><path>` in the browser. That page SHOULD say that the wallet is
  not installed and where to get it. It MUST NOT run script that reads the
  fragment or sends it anywhere.
- W accepts a link only when it starts with exactly W's own `link_prefix`
  followed by `#`. W then goes on as on Android.

A custom URL scheme is not a handoff: any app can register one, and iOS and
Android do not say which app receives it.

### 2.2 Same-device pairing without a compared code

A pairing started by §2.1 MAY replace the comparison of §4.4 with an approval on
W and a return to A that the operating system delivers only to A. It needs all
of these:

- The wallet's registry entry (§2.1) says it takes this section.
- W set `handoffReturn` in its WalletHello (§6.1). W MUST set it only in a
  pairing whose offer arrived by §2.1 and, on Android, whose launching package
  is known (below).
- A then sent `return_link` in its AppHello.

When `handoffReturn` is clear, A sends no `return_link` in its AppHello and both
sides show the code of §4.4, whatever message 0 carried.

`model/handoff.pv` models the iOS form. The Android form gives an attacker less.

```
ret       = H("zeconnect/v1/handoff-return" || sas)        sas of §4.4
ret_text  = "zeconnect1r:" || base64url(ret)                no padding, 55 characters
wake_text = "zeconnect1w"                                   11 characters
```

**Turns.** Each side reads and writes the mailbox for the handshake only while
it is in the foreground. It hands the turn over with a wake: a link or intent
that carries `wake_text`.

1. A PUTs message 0, which carries `return_link` (§4.1). After the 201, A hands
   W the offer (§2.1).
2. W GETs message 0 and PUTs message 1. After the 201, W wakes A.
3. A GETs message 1 and PUTs message 2. After the 201, A wakes W.
4. W GETs message 2 and asks the person to approve (below). On approval W
   returns `ret_text` to A.
5. A confirms the pairing on `ret_text`, with no mailbox operation.

After opening a wake, a side performs no mailbox operation for the pairing, not
even a DELETE (§3), until it is in the foreground again. The offer's `expiry`
bounds the whole exchange.

**Wakes.** Any app can send a wake to either side.

- A wake only makes its receiver GET the handshake id it expects next. Without a
  pairing of this section in progress, or when the id is empty (404), it changes
  nothing.
- A side in the foreground with a pairing in progress MAY poll without a wake,
  and keeps looking after an empty id.
- A side whose wake cannot be delivered (iOS opens no app, or the explicit
  intent resolves to nothing) discards the pairing.
- A wake to W has the form of §2.1, with `wake_text` in place of the offer text:
  on iOS `link_prefix || "#" || wake_text`, as a Universal Link only; on Android
  in the extra `zeconnect.extra.OFFER`.
- A wake to A has the form of the return below, with `wake_text` in place of
  `ret_text`. On iOS, W takes `return_link` from message 0.

**A.**

- On iOS, A claims `return_link` as W claims its link prefix in §2.1:
  `applinks:<host>` and an apple-app-site-association [^apple-universal-links]
  listing A's app id.
- A sends `return_link`, in message 0 and the AppHello, only in a pairing it
  started by §2.1 with a wallet whose registry entry takes this section. A that
  sent it in the AppHello shows no confirmation code.
- A accepts `ret_text` only through that link, as the fragment
  `return_link || "#" || ret_text`. A confirms the pairing when `ret` equals the
  value of its own session. A refuses any other value and shows that a return of
  another pairing arrived. A wake is never a return.
- Any app can open A's link, so A MUST NOT end the pairing in progress because
  of refused returns. Only the offer's `expiry`, the person, or a wake of A's
  that could not be delivered ends it.
- A MUST NOT send a frame of the session, nor act on one it opens, before it
  confirms.

**W.** W refuses an AppHello whose `return_link` differs from the one in message 0.
After message 2, W shows `app_name` and the return target and asks the person to
approve. Before the approval, W stores nothing and accepts no request. On
approval W returns `ret_text`:

- iOS: W opens `return_link || "#" || ret_text` only as a Universal Link
  (`universalLinksOnly`). It shows the link's host as the host the app names for
  itself. iOS does not say who opened W's link, so W MUST NOT say that it was
  opened from that host (§8). When iOS opens no app, W discards the pairing.
- Android: W shows the label and package of the app that started it, from
  `Activity.getLaunchedFromPackage()` [^android-launched-from] on the intent
  that carried the offer. A sets `ActivityOptions.setShareIdentityEnabled(true)`
  [^android-share-identity]; without it, or below Android 14, the package is
  null. W returns `ret_text` to that package in the extra
  `zeconnect.extra.RETURN` of an explicit intent with action
  `zeconnect.action.RETURN`. When the package is null, W leaves `handoffReturn`
  clear, sends no wake, and both sides show the code of §4.4.

**Two offers at once.** While a pairing of this section is in progress, from the
arrival of its offer until the approval or the end of the pairing, W MUST refuse
every other offer of §2.1 that arrives, and end that pairing too. W says that two
apps tried to connect at once.
A wake is not an offer. The same offer text from the same launching package
again, before W has read the first, is one offer, and W keeps it.

**Limit.** An app that hands W its own offer and names A's `return_link` is
approved under A's name. The return goes to A, which refuses it. A MUST show the
person that a wallet approved a pairing this app did not ask for, also when A
has no pairing in progress, unless the return repeats the one that completed A's
own pairing. W holds the pairing until the person removes it, and the person
still approves each payment request on W.

## 3. Mailbox

A mailbox directory stores opaque frames under 16-byte ids.

- `PUT {relay}/m/{hex(id)}` with a body of exactly `FRAME` = 4096 bytes,
  answered 201. The directory MUST refuse any other length (400) and MUST refuse
  a PUT to an id that holds a frame (409). A client that receives 409 GETs the
  id. When the id holds the bytes it sent, or nothing (already read and
  deleted), its frame was stored. Other bytes are another sender's, and the PUT
  has failed.
- `GET {relay}/m/{hex(id)}` returns the frame (200) and leaves it in place, or
  answers 404.
- `DELETE {relay}/m/{hex(id)}` removes the frame and answers 204, whether or not
  the id held one.

Every frame is AEAD output, or KEM ciphertext followed by AEAD output. The
directory serves no other HTTP route to these operations.

**A frame is deleted only after its reader has it.** A reader sends DELETE only
once it has durably saved the frame, or the state the frame produced. It also
deletes a frame it discarded because it did not open (§5.2).

**A frame leaves only after its sender has saved.** A sender MUST durably save
the session, as it is after the call that sealed a frame, before the frame
leaves the device. It MUST NOT PUT a frame sealed from state it has not saved: a
restored session would seal another plaintext under the same ChaCha20-Poly1305
key, nonce and id. A sender keeps frames that have not yet left with the saved
state, and sends them after a restore.

**One copy of a session.** An older copy of a session reuses a key, nonce and
id. A side MUST keep the session state out of backups and out of storage that
moves to another device, and MUST NOT run one session from two copies. On iOS,
use a Keychain item with a `ThisDeviceOnly` accessibility; on Android, storage
excluded from backup and device transfer. A person who restores a device pairs
again.

**Handshake state** MUST NOT be saved. A side that stops before the pairing ends
starts again with a new offer (§8).

**A reader may fetch a frame twice**, when it stopped before its DELETE or the
DELETE failed. The session MUST refuse the second copy without changing state. A
reader keeps the ids it has yet to delete with its saved state and retries them.

**Retention.** A directory MUST drop a frame that is not deleted within a
retention period R of its PUT. A GET does not extend it. R MUST be at least
RESEND (14 days, §5.3), since clients cannot learn R. Handshake frames are held
as long.

Clients MUST assume that a frame not fetched within R of its PUT may be gone,
and that a sender never learns whether or when a frame was read. A payment
request whose frame is lost stays pending at A, never treated as paid or
declined (§6.3). A recovers it with a RequestStatusQuery (§6.4).

**Replay.** The directory keeps no record of deleted or expired ids, so a later
PUT to one stores a frame there again. The session never polls that id again,
and the frame does not open.

**Access.** Clients reach the directory only through its Oblivious HTTP gateway,
by way of a relay that a different party operates (§3.1). Clients MUST NOT send
a push notification per message, which would show its sender and the push
service when each message was sent. An app that sent a request SHOULD tell the
person to open the wallet, which learns of it only when it next reads the
mailbox. The app shows the request as waiting until it is answered.

Handshake ids are derived from the offer secret:

```
hs_prk = HKDF-Extract(salt = "zeconnect/v1/mailbox", ikm = psk)
id_hs(i) = HKDF-Expand(hs_prk, "hs" || u8(i), 16)        i = 0, 1, 2
```

### 3.1 Oblivious HTTP

The three operations of §3 travel as Oblivious HTTP (RFC 9458 [^rfc9458]).

**Suite.** HPKE (RFC 9180 [^rfc9180]) base mode with KEM X-Wing (0x647a,
draft-connolly-cfrg-xwing-kem-11 [^xwing]; Npk 1216, Nenc 1120), KDF HKDF-SHA256
(0x0001) and AEAD ChaCha20-Poly1305 (0x0003). The gateway's private key is a
32-byte X-Wing seed. draft-ietf-hpke-pq-05 [^hpke-pq] requests 0x647a for
MLKEM768-X25519, whose key pair from a 32-byte seed is X-Wing's. Its
`DeriveKeyPair` is not used here.

**Gateway.** The directory's gateway is `{relay}/.well-known/ohttp-gateway` (RFC
9540 §5 [^rfc9540]). GET returns its key configuration as
`application/ohttp-keys` (RFC 9458 §3.2). POST takes an encapsulated request
(`message/ohttp-req`) and answers 200 with `message/ohttp-res`.

**Keys.**

- A client fetches the key configuration before its first operation and MAY keep
  it for the life of the session. One that does not store it fetches it again
  after each start.
- The client fetches it with GET on the URL it POSTs requests to. A relay MUST
  answer that GET with the gateway's key configuration. An answer with a status
  other than 200 is a lost answer.
- The client uses the body only when `H("zeconnect/v1/ohttp-keys" || body)`
  equals the offer's `keys_hash` (RFC 9540 §7.1). A takes its own `keys_hash`
  from its configuration, never from a relay's answer: a relay that chose it
  could read every mailbox id.
- A body with any encoding error is refused whole (RFC 9458 §3.2). Otherwise the
  client uses the first configuration with KEM 0x647a that offers (0x0001,
  0x0003).
- A client MUST NOT fetch the configuration from the directory, also when the
  relay fails or answers another body (§8).

A client sends its requests to no URL but its relay's. It MUST NOT follow a
redirect (3xx) and treats one as a lost answer.

**Relay choice.** A client with a relay of its own POSTs to `{base}/{relay}`:
`base` is that relay's URL without a trailing `/`, and `{relay}` the offer's
directory origin as written, for example
`https://ohttp.example/https://mailbox.example`. A client with none POSTs to
`ohttp_relay`, the relay the app named. Whoever runs that relay learns W's IP
address and when W is active (§8).

- A client with its own relay MUST NOT fall back to `ohttp_relay` when its own
  fails. It retries, or tries another relay of its own.
- W's relay SHOULD be run by neither the directory's operator nor the operator
  of the relay A uses. W cannot check this, so a wallet ships, or lets the
  person set, relays whose operators it knows.
- A directory open to every relay answers GET
  `{relay}/.well-known/ohttp-gateway?allowed_purposes` with 200, content type
  `application/x-ohttp-allowed-purposes` and the purposes it accepts: u16 number
  of entries (not bytes), then each entry as u8 length and bytes. The list holds
  the 46-byte purpose `zeconnect 6b30e43e-cb0b-43c4-a904-02f6da7ea6f5`; with no
  other entry the body is 49 bytes. This is the opt-in of BIP 77 [^bip-0077].
  The directory then MUST accept requests from any relay. One that admits only
  relays it knows answers 404.

**Requests.** A client POSTs each operation to its relay as `message/ohttp-req`,
and the relay forwards it to the gateway (RFC 9458 §5). The encapsulated request
is a known-length binary HTTP message (RFC 9292 [^rfc9292]): method PUT, GET or
DELETE, scheme `https`, an empty authority, path `/m/` and 32 lowercase hex
digits, no header or trailer field, and as content the 4096-byte frame for a PUT
and none otherwise. The answer is the binary HTTP response: the status of §3, no
field, and the frame as content for a 200.

Each message is padded with zero bytes to `PLAIN` = 4160 bytes (RFC 9292 §3.8;
the longest, a PUT, is 4148). An encapsulated request is 5303 bytes (7 + 1120 +
4160 + 16) and an encapsulated answer 4208 (32 + 4160 + 16). A receiver MUST
refuse non-zero padding and any other length.

**Errors.** The gateway answers a request it cannot open (wrong length, unknown
key id or algorithms, failed decryption) without protection: 400, with the
`ohttp-key` problem type (RFC 9458 §5.3) for an unknown key id or algorithms,
and 415 for another content type. A request that opens but is not an operation
above gets a sealed answer with status 400 inside. A client treats an answer
that is not an encapsulated response as a lost answer and may retry the
operation. It refetches the key configuration only for a new pairing.

**Retries.** RFC 9458 §6.5.1 forbids an automatic retry without a sign that the
request was not processed. This binding allows it, because repeating an
operation of §3 is harmless: a second copy stored after the reader's DELETE is
refused if it is read, and expires. Each retry is encapsulated anew.

Vectors: RFC 9458 Appendix A (core `rfc9458_appendix_a`); draft-ietf-hpke-pq-05
Appendix A.5, this suite (core `hpke_pq_appendix_a5`); and
`core/tests/vectors/ohttp-python.json`, made by `diff/ohttp_ref.py`, against
which `diff/run.sh` checks the Rust core.

## 4. Handshake

Messages 1 and 2 follow the PQNoise pattern `pqNK` [^pqnoise], the KEM form of
Noise `NK`. W is the initiator. A's per-pairing KEM key is the responder static
key, which W knows through `commit`. The main changes are below. Because of
them the published proof does not cover it:

- The psk is mixed into the chaining key at initialisation (`MixKey(psk)`, with
  the offer already in `h`), not by Noise's `psk0` modifier [^noise].
- Message 0, which delivers `pkA` under a key from the psk, comes first.
- `pkE` is sealed inside `c1` (§4.2) and `ct2` inside `c2a` (§4.3).
- Nonces are big-endian (§1).
- The split gives the session root and the code key (§4.4), not two cipher
  states.
- The confirmation code (§4.4) is added.

The evidence for this handshake is the symbolic model `model/connect.pv`.

State: chaining key `ck`, transcript hash `h`, current key `k`, nonce counter
`n`.

```
MixHash(x):    h = H(h || x)
MixKey(ikm):   out = HKDF(salt = ck, ikm, info = "", 64); ck = out[0:32]; k = out[32:64]; n = 0
Seal(pt):      c = AEAD(k, n, h, pt); n = n + 1; MixHash(c); return c
Open(c):       pt = AEAD-Open(k, n, h, c) or abort; n = n + 1; MixHash(c); return pt
```

Initialisation, both sides:

```
h  = H("zeconnect/v1/handshake")
ck = h
MixHash(offer)          the full offer bytes
MixHash(pkA)
MixKey(psk)
```

### 4.1 Message 0, A → W, at `id_hs(0)`

```
k0 = HKDF(salt = "zeconnect/v1/msg0", ikm = psk, info = "", 32)
nA = 32 random bytes                       A's code nonce, kept until message 2
cA = H("zeconnect/v1/sas-commit" || nA)
frame0 = AEAD(k0, 0, id_hs(0), pkA || cA || block(4080 - 1216 - 32, link))
link   = return_link of a pairing of §2.2 (the AppHello's, §6.1), else empty
```

W decrypts and takes the first 1216 bytes as `pkA'` and the next 32 as `cA`. W
keeps `cA` for message 2. W MUST abort unless all of these hold:

- The other 2832 bytes are a `block` (§4.2) whose body is empty or a
  `link_prefix` of §2.1 of 11..=256 bytes. An empty `link` encodes as 2832 zero
  bytes.
- `H("zeconnect/v1/commit" || pkA') == commit`.
- `pkA'` decodes as an X-Wing public key (the ML-KEM part passes the FIPS 203
  §7.2 [^fips203] modulus check).

Of message 0, only `pkA` is mixed into the transcript. W keeps `link` for the
wake of §2.2 and ignores it when W does not take part in §2.2.

### 4.2 Message 1, W → A, at `id_hs(1)`

W:

```
(ss1, ct1) = KEM.Encaps(pkA)
MixHash(ct1)
MixKey(ss1)
(skE, pkE) = KEM.KeyGen()                  W's ephemeral
nW = 32 random bytes                       W's code nonce
c1 = Seal(pkE || nW || block(1712, WalletHello))
frame1 = ct1 || c1                          1120 + 2960 + 16 = 4096
```

`block(n, body)` is `u16(len(body)) || body || zeros(n - 2 - len(body))`.
`len(body) > n - 2` MUST be refused. On receipt any non-zero padding byte MUST
be refused.

A splits `frame1`, decapsulates `ct1` with `skA`, mixes as above and opens `c1`.
A MUST validate `pkE` as in §4.1. A then deletes `skA` and marks the offer
consumed.

### 4.3 Message 2, A → W, at `id_hs(2)`

A:

```
(ss2, ct2) = KEM.Encaps(pkE)
c2a = Seal(ct2)                             1120 + 16, nonce 1 under the key of c1
MixKey(ss2)
c2b = Seal(nA || block(2912, AppHello))     32 + 2912 + 16
frame2 = c2a || c2b                         1136 + 2960 = 4096
```

W opens `c2a`, decapsulates `ct2` with `skE`, calls `MixKey(ss2)` and opens
`c2b`. W MUST abort unless `H("zeconnect/v1/sas-commit" || nA) == cA`. W then
deletes `skE`.

### 4.4 Split

```
out  = HKDF(salt = ck, ikm = "", info = "zeconnect/v1/split", 64)
root = out[0:32]
code = out[32:64]        request code key (§6.2.1)
sas  = H("zeconnect/v1/sas" || pkA || pkE || nA || nW)
```

Neither side can choose its part of `sas` knowing all of the other's. A
committed to `nA` in message 0, before W chose `pkE` and `nW`, and W sent those
before it learns `nA`.

The session starts in epoch 0 from `root` (§5.1). Each side keeps `code` for the
life of the session; a rekey does not change it.

**Confirmation code.** Except in a pairing of §2.2, both sides MUST show the
6-digit code `u32(sas[0:4]) mod 1000000`, zero-padded, and ask the person to
confirm that the two match.

- A MUST NOT send a frame of the session, nor act on one it opens, until the
  person confirms on A.
- W MUST NOT act on a request until the person confirms on W.
- W has a code only once it accepted message 2. A pairing W refused (an expired
  offer, §2) shows no code on W, so the person does not confirm it on A.

### 4.5 What the handshake guarantees

- W knows it talks to the holder of `skA`, the key committed in the offer it
  scanned. Only that party can decapsulate `ct1` and so produce `c2a`.
- A knows message 1 came from a holder of `psk`.
- The session key depends on `ss1`, to A's per-pairing key, and on `ss2`, to W's
  ephemeral key. Once `skA` and `skE` are deleted, no key left on either device
  opens the recorded handshake. §5.3 says what saved session state still opens.
- Confidentiality and authentication both rest on X-Wing (hybrid) and the
  secrecy of the offer channel. No classical-only signature is used.
- The confirmation code exposes an attacker who sees the QR code first and pairs
  with A in W's place: W shows no code, so the person does not confirm on A.
- The code also exposes an attacker who hands W an offer of its own while it
  pairs with A in W's place, except with probability about 10⁻⁶ per pairing.

## 5. Session

### 5.1 Epoch keys

For epoch `e` with root key `R`:

```
out = HKDF(salt = R, ikm = "", info = "zeconnect/v1/epoch", 128)
ck_AW = out[0:32]     A→W chain
ck_WA = out[32:64]    W→A chain
mb_AW = out[64:96]    A→W mailbox secret
mb_WA = out[96:128]   W→A mailbox secret
```

### 5.2 Messages

The n-th message (n = 0, 1, …) in direction d of epoch e:

```
out = HKDF(salt = ck_d, ikm = "", info = "zeconnect/v1/msg", 64)
ck_d = out[0:32]; mk = out[32:64]
id   = HKDF-Expand(mb_d, "id" || u32(e) || u64(n), 16)
frame = AEAD(mk, 0, 0x01 || id, block(4080, u8(type) || body))
```

The frame carries no header. The receiver knows `(e, n)` from the id it polled.

**Stored keys.** A receiver polls the next expected id of each live epoch. To
accept out-of-order frames, it MAY derive and store message keys for up to
`MAX_SKIP` = 64 ids ahead, and then also polls the id of every stored key. It
fetches no frame further ahead. A receive chain holds at most `MAX_SKIP` stored
keys and deletes the oldest first. A frame whose key was deleted MUST be
refused.

**Polling.** A frame the directory lost (§3) leaves its id empty for good, so a
receiver that polls only a few ids ahead can miss every later frame.

- A receiver polls the next `MAX_SKIP` + 1 ids of each live epoch on its first
  poll after it starts and at least every 30 minutes after.
- A frame this side has to send SHOULD NOT wait for that poll to finish. A poll
  stopped for one does not count, and the next poll reads those ids again.
- Between those polls a receiver reads the next id of each live epoch, and after
  a frame the one that follows. It reads the ids of stored keys only about once
  a minute.
- Every read costs 9511 bytes, and the 65-id polls about 30 MB a day for each
  live epoch. A receiver SHOULD read often only while an answer is likely:
  during a pairing, or in the minutes after a frame was sent or received or the
  program came to the front.

**Opening a frame.** Each message key and chain key is deleted once used.

- A frame that fails to open is discarded, and the expected counter does not
  advance.
- A frame whose AEAD opens and whose block (§4.2) is well formed is consumed and
  deleted, also when its body is refused. A Revoke that waits (§5.4) is the one
  exception.
- A type sent against its direction in §7, and a RekeyAccept with no RekeyOffer
  outstanding, MUST be refused.

### 5.3 Rekey

```
RekeyOffer  (type 0x30): pkR [1216]         sender generates (skR, pkR)
RekeyAccept (type 0x31): ctR [1120]         receiver: (ssR, ctR) = Encaps(pkR)
R' = HKDF(salt = R, ikm = ssR, info = "zeconnect/v1/rekey", 32)
```

Each side SHOULD start a rekey after sending 20 messages in the epoch or 1 day,
whichever is first, and has at most one RekeyOffer outstanding. An offer is
outstanding from when it is sent until its RekeyAccept arrives or the sender
accepts the peer's offer.

- **Tie.** If both sides have an offer outstanding, W ignores A's offer and A
  accepts W's.
- **Bad key.** The receiver validates `pkR` as `pkA'` in §4.1. An invalid one
  MUST be refused, and the epoch does not change.
- **Old epoch.** A RekeyOffer or RekeyAccept that opens under the previous
  epoch's keys is ignored, except as **Re-sent accept** provides.

**Switch.** Both sides move to epoch e+1 with root `R'`. The accepter switches
its sending direction after sending RekeyAccept, the offerer after receiving it.
At the switch each side derives the epoch e+1 chains from `R'`, overwrites `R`
with `R'` and deletes `skR`. A state captured later cannot rederive a message
key already used in epoch e.

- Each side keeps epoch e's receive chain and its stored keys (§5.2) until its
  next switch, so frames the peer sealed before moving still open.
- The offerer deletes epoch e's send chain at the switch.

**Re-sent offer.** A side whose offer has been outstanding for `RESEND` = 14
days (1 209 600 s, the smallest R of §3) SHOULD send it again: a new RekeyOffer
frame, the next message of the current epoch, with the same `pkR`. It keeps
`skR`, and the 14 days count from the re-send. While an offer is outstanding, a
side MUST NOT send a different key. Without a re-send, an offer that expired
unread could stop all rekeys.

The peer acts on the first copy it opens. A later copy opens under the previous
epoch's keys and is ignored (or answered, as **Re-sent accept** provides), or no
longer opens. The tie rule also settles crossing copies.

**Re-sent accept.** Until the first valid frame of epoch e+1 arrives, the
offerer may not have the accept. Until then the accepter keeps epoch e's send
chain, `ctR`, and SHA-256(`pkR`) of the offer it accepted. It then deletes all
three.

- When a RekeyOffer opens under the previous epoch and its `pkR` hashes to the
  kept value, the accepter sends a new RekeyAccept frame with the same `ctR`, as
  the next message of the previous epoch's send chain. It stays in epoch e+1.
- The offerer, still in epoch e, opens the copy, derives the same `R'` and
  switches. A further copy is ignored or no longer opens.

The offerer's next re-sent offer thus recovers a lost accept. The offerer then
reads the frames of epoch e+1 sent meanwhile, if the directory still holds them
(§3).

### 5.4 Revocation

`Revoke` (type 0x20, empty body). Either side MAY send it. The sender deletes
the session immediately after sending, the receiver on receipt. A revoked or
deleted session MUST NOT be reused; pairing again requires a new offer.

**Which epoch.** An accepter that still keeps a sent RekeyAccept (§5.3) seals
the Revoke as the next message of the previous epoch's send chain, because the
offerer may not be able to open epoch e+1.

**Frames still unread.** A Revoke can open while frames sent before it are
unread, a payment's result among them. This is so when it opens under the
previous epoch, or under the current epoch while a key is stored for an earlier
id (§5.2). The receiver then MUST, in this order:

1. Read the current epoch's next `MAX_SKIP` + 1 ids and the ids of
   its stored keys, and read them again after each read in which a frame other
   than the Revoke opened.
2. Act on the results and answers those frames hold. It sends nothing more: a
   RekeyOffer or a query found there has no answer, and W drops a request found
   there unshown.
3. Delete the session.

Until step 3 the Revoke counts as unread: its key is kept and no state changes,
so a receiver that stops in between finds it again. When the accept itself was
lost, the offerer cannot read the new epoch, and requests without a result stay
undecided (§6.3).

**Open payments.**

- Before W sends Revoke, or erases the session with the wallet or the account it
  belongs to, it MUST answer every request without a result: 1 or 2 where
  signing has not begun, 3 where it is in doubt.
- W SHOULD poll once before that, because A gets no answer for a request W never
  read. When the person ends the session, that poll MUST end within a number of
  reads A cannot raise, and it does not read behind a Revoke of A's. Otherwise A
  could hold the session open by sending.
- Once W has sent or received a Revoke it MUST take every request of the session
  for which signing has not begun off its screen, and MUST NOT begin to sign it.
- A that sends Revoke with a request pending gives up its answer (§6.4). It
  SHOULD withdraw the request (§6.7) and wait for the answer first, and MUST
  tell the person when it does not.

## 6. Bodies

Encoding is strict and deterministic:

- Fields come in the order listed. A field is optional only where a capability
  bit decides its presence (§6.1 `max_payments`, §6.7).
- `str16` = `u16 length || UTF-8`. Limits count bytes.
- Lists = `u16 count || items`.
- Trailing bytes, invalid UTF-8 and unknown types MUST be refused.

### 6.1 Hellos

```
WalletHello: wallet_name str16 (1..=64)
             network     u8      0 = mainnet, 1 = testnet, 2 = regtest
             caps        u32     bit 0 multiRecipient, bit 1 nu63 (pays Orchard receivers into Ironwood per ZIP 326; §6.2 rule 7),
                                 bit 2 queries (answers §6.4 and §6.5),
                                 bit 3 maxPayments (a max_payments field follows),
                                 bit 4 swaps (takes swap payment requests, §6.6),
                                 bit 5 handoffReturn (takes the return of §2.2),
                                 bits 6 and 7 reserved for the access extension (zeconnect docs/ACCESS.md),
                                 bit 8 lifecycle (requests end and pairing is confirmed, §6.7),
                                 other bits MUST be zero
             max_payments u16    present exactly when bit 3 is set: the most payments
                                 W takes in one request (§6.2 rule 10), 2..=65535
AppHello:    app_name    str16 (1..=64)
             max_zat     u64     upper bound A will ever request in one payment request,
                                 1..=2 100 000 000 000 000 (21 000 000 × 10^8);
                                 0 only to a W that set bit 7 (view only, access extension)
             return_link str16   (11..=256) optional: present only in a pairing of §2.2,
                                 a link_prefix of §2.1
```

**`return_link`.** A MUST NOT send it to a W whose WalletHello lacks bit 5. A W
without bit 5 refuses an AppHello with bytes after `max_zat`. A W with it
accepts nothing after `max_zat` (no §2.2 return), or exactly one `return_link`
that is a `link_prefix` and equals message 0's `link` (§4.1), and refuses
anything else.

**Access extension.** It is a separate document of the reference implementation
[^zeconnect]. An implementation of this document alone refuses a WalletHello
that sets bit 6 or 7, a `max_zat` of 0, and types 0x40..=0x4F.

**Network.** A receiver MUST refuse any other `network` value. Each network has
its own address encodings (zcash_address 0.15.1 `src/constants.rs`
[^zcash_address], modules `mainnet`, `testnet`, `regtest`):

| | main | test | regtest |
|---|---|---|---|
| Sapling HRP (Bech32) | `zs` | `ztestsapling` | `zregtestsapling` |
| Unified Address HRP (Bech32m), revision 0 | `u` | `utest` | `uregtest` |
| Unified Address HRP, revision 2, shielded-only | `zu` | `zutest` | `zuregtest` |
| Unified Address HRP, revision 2, transparent-including | `tu` | `tutest` | `turegtest` |
| TEX HRP (Bech32m) | `tex` | `textest` | `texregtest` |
| P2PKH, P2SH prefixes (Base58Check) | `0x1CB8`, `0x1CBD` | `0x1D25`, `0x1CBA` | `0x1D25`, `0x1CBA` |

**Unified Addresses.** Either revision is decoded in full as ZIP 316 [^zip-0316]
defines it: items in ascending typecode order without duplicates, receivers of
their fixed lengths, no P2PKH with P2SH, typecodes and lengths as canonical
compactSize, and the 16-byte padding naming the HRP. Only then is its network
compared, so a malformed address is refused as not shielded on any network.

- An all-uppercase string is its lowercase form. Mixed case MUST be refused.
- A revision 0 address MUST hold a Sapling or Orchard receiver.
- Typecode `0x04` (ZIP 273 [^zip-0273], a draft) is a transparent receiver of 33
  bytes. An address that holds it beside a P2PKH, P2SH or Sapling receiver MUST
  be refused.
- Metadata items (typecodes `0xC0..=0xFC`) are not receivers. A revision 0
  address holding a metadata item of typecode `0xE0` or above MUST be refused.
- A revision 2 address MUST be refused for an unrecognised metadata item of
  `0xE2` and above, for an expiry height (`0xE0`) not of 4 bytes or an expiry
  time (`0xE1`) not of 8, and, under a `zu` HRP, for a transparent receiver.
- These checks do not evaluate expiry values, nor whether a receiver is a valid
  curve point or key. The wallet does both when it builds the transaction, and
  refuses the request if it cannot pay (§6.2 rule 9).

**Regtest** is a local development chain with no value. The §6.2 rules apply on
it exactly as on testnet. An app SHOULD refuse a WalletHello with `network` 2 in
a release build, before showing the confirmation code; the protocol does not
enforce it.

**`maxPayments`.** A wallet whose signer limits one transaction, for example an
offline signer that takes a bounded number of outputs, sets bit 3 and the
largest count it can sign in one transaction.

- Bit 3 MUST NOT be set without bit 0.
- A receiver MUST refuse a WalletHello with bit 3 set and the field missing, a
  `max_payments` below 2, bit 3 without bit 0, or bytes after `caps` when bit 3
  is clear.
- Without bit 3 the only limits are rule 4, the 3800-byte URI (§6.2) and
  `max_zat`.

### 6.2 Payment request (A → W, type 0x10)

```
request_id [16]  random
uri        str16  a ZIP 321 URI, at most 3800 bytes
expires    u64    present exactly when W set `lifecycle`: unix seconds, above 0 (§6.7)
```

The URI carries one or more payments (ZIP 321 [^zip-0321] `address.N`,
`amount.N`, `memo.N`, `label.N`). It MUST match ZIP 321's grammar and semantics.
In addition:

- Every parameter of the query is non-empty and has `=`: `zcash:addr?`, `&&`, a
  trailing `&` and a bare `x` MUST be refused.
- Every value percent-decodes to UTF-8, known parameter or not. A `%` that does
  not begin two hex digits makes the URI invalid (RFC 3986 `pct-encoded`
  [^rfc3986]).

The sender keeps these rules, and the receiver re-checks them before it shows
anything:

1. **Orchard only.** Every recipient address MUST be a Unified Address whose
   receivers include an Orchard (typecode `0x03`) receiver. Transparent
   addresses, TEX addresses (ZIP 320 [^zip-0320]), Sapling addresses, Unified
   Addresses whose only shielded receiver is Sapling (`0x02`), and Unified
   Addresses with no shielded receiver MUST be refused: from NU8 activation no
   wallet may move value into the Sapling pool from outside it (ZIP 219
   [^zip-0219]). The receiver typecodes of the decoded address decide, never its
   string prefix. The URI carries the address in lowercase, with the revision
   and prefix it was given in and nothing beside it. The text before the URI's
   query MUST be ASCII letters and digits only.
2. **Network.** Every address MUST be for the network in WalletHello.
3. **Amounts.** Every payment MUST carry an amount of at least 1 zatoshi.
   Amounts are integer zatoshi. Their sum MUST NOT exceed `max_zat` or
   21 000 000 × 10⁸.
4. **Multiple payments** are sent only to a wallet whose WalletHello set
   `multiRecipient`. A wallet that set it MUST pay every payment of the request
   in one transaction or refuse the whole request.
5. **Session only.** Payment requests are only sent inside the session. An app
   MUST NOT hand a request with more than one payment to a wallet as a plain
   `zcash:` URI or QR code.
6. **Memos.** Payments are matched by txid and amount; nothing depends on a memo
   arriving. A payment's `memo` MUST be text the wallet can show: the UTF-8 text
   form of ZIP 302 [^zip-0302], held to the characters of rule 8 with U+000A
   (line feed) also allowed, and not blank as rule 8 defines it, a line feed
   counting as blank. A memo of any other form, or one that breaks this, or
   whose base64url text has unused bits that are not zero, MUST be refused with
   the whole request. The ZIP 302 "no memo" encoding and an empty text are no
   memo. An empty `message` is no message.
7. **Orchard receivers need `nu63`.** A request MUST NOT include a payee whose
   address has an Orchard receiver (typecode `0x03`) unless the wallet's
   WalletHello set `nu63`. By rule 1, a wallet that did not set `nu63` is
   therefore sent no payment request. A wallet that set `nu63` MUST pay an
   Orchard receiver into the Ironwood pool and MUST NOT pay any external
   receiver in the Orchard pool after NU6.3 activation (ZIP 326 [^zip-0326]).
   For a Unified Address with both Orchard and Sapling receivers it MUST pay the
   Orchard receiver and MUST NOT pay the Sapling one. Each payee is checked in
   paramindex order, rules 1 and 2 before the others.
8. **Labels and shown text.** A payment MAY carry a ZIP 321 `label`: who is
   paid, for the wallet's approval screen. Decoded, it MUST be 1..=96 bytes of
   UTF-8, MUST NOT be blank and MUST NOT contain a barred character. In
   percent-decoding, `+` is a literal plus sign (RFC 3986). A label is the app's
   claim about the address. A wallet shows it beside the address, never in its
   place.

   **Barred** are the characters that break, reorder or hide text on screen:
   - a control character (Unicode general category Cc: U+0000..=U+001F,
     U+007F..=U+009F), a line or paragraph separator (U+2028, U+2029);
   - a bidirectional embedding, override or isolate (U+202A..=U+202E,
     U+2066..=U+2069);
   - an invisible character: U+00AD, U+034F, U+115F, U+1160, U+17B4, U+17B5,
     U+180E, U+200B, U+2060..=U+2065, U+206A..=U+206F, U+3164, U+FEFF, U+FFA0,
     U+FFF0..=U+FFFB, U+1BCA0..=U+1BCA3, U+1D173..=U+1D17A, U+E0000..=U+E00FF,
     U+E01F0..=U+E0FFF;
   - a variation selector that does not come directly after a character of its
     bases:

     | Selector | Bases |
     |---|---|
     | U+180B..=U+180D, U+180F | U+1820..=U+18AA (Mongolian letters) |
     | U+FE00..=U+FE0F | `#`, `*`, `0`..=`9`, U+00A9, U+00AE, and every character from U+1000 on that is neither blank nor a variation selector |
     | U+E0100..=U+E01EF | U+3400..=U+4DBF, U+4E00..=U+9FFF, U+FA0E..=U+FA29, U+20000..=U+3FFFF (ideographs) |

   Text is **blank** when it holds no character but these: the spaces U+0020,
   U+00A0, U+1680, U+2000..=U+200A, U+202F, U+205F, U+3000; the empty Braille
   pattern U+2800; and the marks and joiners U+061C, U+200C..=U+200F.

   The barred characters and the variation selectors are the property
   Default_Ignorable_Code_Point of Unicode 17.0 [^ucd-derived] without U+061C
   and U+200C..=U+200F, and with Cc, U+2028, U+2029 and U+FFF9..=U+FFFB added.
   U+061C and U+200C..=U+200F are allowed anywhere, because some scripts and
   emoji sequences use them.

   The same characters are barred elsewhere:
   - A ZIP 321 `message` that is not empty, the offer's `app_name` (§2), and the
     `wallet_name` and `app_name` of the hellos (§6.1) MUST NOT be blank and
     MUST NOT contain a barred character. A `message` has no length rule beyond
     the URI's.
   - The `reason` of a payment or swap result (§6.3, SWAP §2) MUST NOT contain a
     barred character either, but may be blank. The app shows no reason.
   - An offer or message carrying a string that breaks this MUST be refused. A
     request with one label that does MUST be refused whole.
   - These rules apply to what arrives and what is sent, not to the names of a
     session already saved.
9. **Exact outputs.** A wallet that accepts a request MUST pay exactly its
   payments in one transaction: one output per payment, each address the amount
   the request gives it, paid to the Orchard receiver of its Unified Address in
   the Ironwood pool and never to another receiver. It MUST NOT merge, split or
   re-route a payment or change its amount, and MUST NOT add an output other than
   change to the wallet's own account and the zero-value outputs that pad a
   shielded bundle. Beyond that the wallet spends only the fee. A wallet that
   cannot build that transaction (a fee rule, a missing pool, too many outputs)
   MUST refuse the whole request (§6.3 status 2) and builds nothing else in its
   place.
10. **Payment limit.** A request MUST NOT carry more payments than a
    WalletHello's `max_payments`, when it is present. A splits more payments
    into several requests, grouped as it chooses. Each request is paid by its
    own transaction, so A tracks each separately and treats the set as paid only
    when every one is.
11. **Duplicate rule.** A request id is used once in a session.
    - W keeps one record of the last 1024 request ids it received (0x10 and
      0x16), answered 6 for (§6.4) or saw withdrawn before they arrived (§6.7),
      and which of them it never received.
    - W MUST refuse a request whose id is in the record or is pending (rule 12).
      The refused request is never shown.
    - An id that has left the record and is not pending is taken as a new
      request. A can push an id out, for example by withdrawing 1024 ids it
      never sent (§6.7). A host MUST NOT decide from this record whether a
      request was already paid. It keeps its own record of what it signed.
12. **Pending limit.** At most 1024 requests (0x10 and 0x16 together) are
    pending: sent or received without a result. A MUST refuse to send a request
    while 1024 of its own are pending. W MUST refuse a request received while
    1024 are pending, and never shows it.
13. **Shown before approval.** The wallet's approval screen MUST show:
    - for every payment, the amount, the address (shortened only where the whole
      address can be opened from the same screen), the label as A's name for the
      payee, and the whole memo and ZIP 321 `message`;
    - for the request, the total, the fee, and `app_name` as a name the app gave
      itself.

    A wallet that sends the payee a memo MUST have shown that memo. A wallet
    that cannot show a part of the request MUST refuse the whole request (status
    2).

Rule 7 does not apply to a plain single-payee `zcash:` URI (rule 5); ZIP 326
binds the wallet that receives it directly. Rules 1, 2 and 7 apply to one
address on its own, so an app can test an address where it is entered.

#### 6.2.1 Request code

Both sides MAY show a short code for a payment request, so the person can see
that the wallet's approval screen shows the request the app sent:

```
v    = u24(HKDF(salt = code, ikm = request_id, info = "zeconnect/v1/request-code", 3)) >> 4
sym  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"         Crockford base32: no I, L, O or U
rc   = sym[v >> 15 & 31] || sym[v >> 10 & 31] || sym[v >> 5 & 31] || sym[v & 31]
```

`code` is the request code key of §4.4. The result is four symbols, 20 bits: 32⁴ =
1 048 576 codes. A shows `rc` beside the request it sent, W on its approval
screen for the request it received.

- **A match shows** that the request on W's screen has the `request_id` of the
  one on A's screen and arrived over this session. Any other request, also one
  from another session, gives the same code with probability 2⁻²⁰ (about 9.5 ×
  10⁻⁷). With k requests open at once, two share a code with probability about
  k(k-1)/2 × 2⁻²⁰, 1.1 × 10⁻⁴ for k = 16. The directory and the relay cannot
  compute a code.
- **A match does not show** the payees, amounts and labels. The session
  authenticates those (§5.2). The code does not help against a compromised peer
  device. The person compares it; the protocol does not check it.

### 6.3 Payment result (W → A, type 0x11)

```
request_id [16]
status     u8     0 broadcast, 1 declined, 2 not built, 3 built, not sent
txid       [32]   status 0: the broadcast transaction id, not all zero
                  status 3: the built transaction's id, or 32 zero bytes
                            when the wallet does not know it
                  status 1, 2: 32 zero bytes
reason     str16  0..=200 bytes; empty when status 0
```

| Status | Meaning | A transaction exists | A may |
|---|---|---|---|
| 0 broadcast | handed to the network | yes | record it as sent (by txid) |
| 1 declined | the person declined on the wallet's approval screen | no | ask again |
| 2 not built | refused before any transaction was built (funds, a policy of the wallet's own, an error), or expired or withdrawn before it was signed (§6.7) | no | ask again |
| 3 built, not sent | built and signed, not known to have reached the network | yes | neither |

**Dropped requests.** A request that decrypts but fails the receiver's re-check
of §6.2 is dropped without a result and without a record. W answers a
RequestStatusQuery for it with 6 (§6.4).

**Status 3 may still land.** The wallet may yet broadcast the transaction, or
may already have. A MUST NOT record a status-3 request as paid and MUST NOT send
it again as though nothing were built. A holds it until a person, or the
wallet's history, says which way it went.

**A wallet in doubt reports 3.** A wallet MUST report status 2 only when it
knows no signed transaction for the request exists: it stopped before signing,
or it destroyed what it built before any of it was handed to a network
component. Any failure after signing (a broadcast that errored, timed out, was
cut off, or whose outcome the wallet cannot read) is status 3. A wrong 2 can
have the payment made twice, and this protocol has no remedy for an overpayment.

**Doubt ends.** Every transaction W builds for a request MUST have an expiry
height. Before W begins to sign, it records a height after which nothing it
signs for the request can be mined. A wallet that answered 3 without a txid
because it does not know whether it signed MUST settle it. Once it has scanned
past that height, it answers a RequestStatusQuery with the transaction it found
in its history (state 4), or with 2 when it scanned without a gap and found none
that pays the request.

**What A refuses.** A receiver MUST refuse a result whose status is not 0..=3, a
status-0 result whose txid is all zero or whose reason is not empty, and a
status-1 or status-2 result whose txid is not all zero. A result for an unknown
`request_id`, or a second result for one request, MUST be refused.

**No result yet.** A treats a request with no result as pending, never as paid
or declined. A RequestStatusQuery (§6.4) recovers a lost result or settles a
status 3.

**Transaction id byte order.** Every `txid` field in this protocol (§6.3, §6.4,
§6.5) carries the 32 bytes in the order a block explorer and a node's RPC
display them. That is the reverse of the order in which the transaction's digest
is computed (the double SHA-256 of a v1-v4 transaction, the ZIP 244 [^zip-0244]
digest of a v5 one). A wallet whose library keeps ids in digest order
(librustzcash `TxId`) MUST reverse them before sending and after receiving.
Vector: the v4 testnet transaction of `core/tests/vectors/txid-order.json`
(zcash_primitives 0.26.4, `src/transaction/tests/data.rs`
[^zcash_primitives-data], testnet block 280003) has double-SHA-256 digest
`3956b54c…bdf064` and is sent as the bytes of
`64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639`.

### 6.4 Request status (A → W type 0x12, W → A type 0x13)

A RequestStatusQuery asks the wallet what its own record says became of a
request A sent. A MAY send it any number of times, before or after a result was
delivered or lost.

```
RequestStatusQuery (0x12):  query_id   [16]  random, fresh for each query
                            request_id [16]
RequestStatusAnswer (0x13): query_id   [16]  the query's
                            request_id [16]  the query's
                            state      u8
                            txid       [32]  explorer byte order (§6.3)
                            height     u32   block height; state 4 only
                            further fields exactly when W set `lifecycle` (§6.7)
```

| State | Meaning | txid | height |
|---|---|---|---|
| 0 broadcast | handed to the network; not known to be mined or expired | not all zero | 0 |
| 1 declined | the person declined; nothing was built | all zero | 0 |
| 2 not built | refused before any transaction was signed | all zero | 0 |
| 3 built, not sent | signed, not known to have reached the network | the built id, or all zero | 0 |
| 4 mined | the transaction is in a block | not all zero | above 0 |
| 5 expired | the transaction expired unmined; it can no longer land | not all zero | 0 |
| 6 unknown | the wallet holds no record of the request | all zero | 0 |
| 7 waiting | received and not decided, nothing signed; only with `lifecycle` (§6.7) | all zero | 0 |

**States 0..=3** mean what the §6.3 statuses of the same number mean. **A wallet
in doubt answers 3, never 1 or 2.** It answers 1 or 2 only when it knows no
signed transaction for the request exists. A wallet that cannot read its own
record of the request answers 3 with an all-zero txid.

**State 6 is final.** A MAY treat 6 as it treats 2: this wallet will never pay
the request.

- W answers 6 only for a request id this session never received, or whose
  request it dropped under §6.3. W then records the id as seen (§6.2 rule 11).
  If the request arrives afterwards, it MUST be refused and never shown.
- A wallet that received the request and has since lost its record of it answers 3.
  W keeps its record of every request it signed a transaction for as long as the
  session lives.
- State 6 says nothing about a request sent in an earlier session or to another
  wallet. A MUST NOT ask about such a request, or read any answer about it as 1,
  2 or 6.

**A named txid stands.** Once a result or an answer named a txid for a request,
a later 1, 2 or 6 contradicts it. A MUST NOT ask for the payment again on that
answer, and holds the request as status 3. A 5 (expired) is no contradiction.

**A's record.** A keeps a record of the request ids it sent in the session,
saved with the session. A MUST refuse to send a RequestStatusQuery for any other
id. The record is bounded: the reference core keeps the last 1024 ids sent, and
also accepts any request still without a result. An id that has left the record
MUST be refused.

**Queries.**

- A sends a query only to a wallet whose WalletHello set `queries`. A wallet
  that did not set it MUST refuse one.
- Each side holds at most 16 open queries. Opening another forgets the oldest,
  whose answer is then refused.
- W answers each query at most once, with the query's `request_id`. W MUST
  refuse a second query with an open `query_id`.
- A MUST refuse an answer whose `query_id` names no open query (unknown or
  already answered), whose `request_id` differs from the query's, that answers a
  TxStatusQuery, or that breaks the table above.

### 6.5 Transaction status (A → W type 0x14, W → A type 0x15)

A asks where transactions stand in the wallet's own history, and what each
brought to the wallet's account.

```
TxStatusQuery (0x14):  query_id [16]
                       txids    u16 count (1..=90) || count × [32]   explorer byte order,
                                                                      distinct, none all zero
TxStatusAnswer (0x15): query_id [16]
                       entries  u16 count || count × entry, one per queried txid, in the query's order
entry                = txid         [32]  the queried txid
                    || state        u8
                    || height       u32   block height; state 0 only
                    || received_zat u64   zatoshi this transaction added to the wallet's account
```

| State | Meaning | height | received_zat |
|---|---|---|---|
| 0 mined | in a block | above 0 | ≥ 0 |
| 1 waiting | in the mempool, or still being sent | 0 | ≥ 0 |
| 2 expired | expired unmined | 0 | ≥ 0 |
| 3 absent | the wallet read its history and holds no such transaction | 0 | 0 |
| 4 unread | the wallet could not read its history | 0 | 0 |

**A MUST NOT treat 4 (unread) as 3 (absent).** Absent is evidence that a
transaction will not land through this wallet; unread is no evidence. Clearing a
pending send on an unread answer can have the payment made twice.

**A wallet in doubt answers 4**, for any txid it cannot place when its history
is not fully scanned or a read fails.

**One account.** W chooses one account when it pairs, pays the session's
requests from it and answers queries from it. W states mined, here and in §6.4,
only at the depth it treats as confirmed itself.

**`received_zat`** is the transaction's balance change to that account when the
change is above zero, and 0 otherwise. It is at most 21 000 000 × 10⁸. To a
payee app, money arrived when the transaction is mined and `received_zat` is
above zero. The wallet reads all of this from its own scanned state. It MUST NOT
look a queried txid up on a server.

**Size.** A session body holds 4096 − 16 (tag) − 2 (block length) − 1 (type) =
4077 bytes. An answer of n entries is 16 + 2 + 45n bytes, 4068 for the limit of 90.
A asks about more transactions with more queries.

**Refusals.** `queries` gates this message as it gates §6.4, with the same
open-query limit and matching rule. A MUST refuse an answer whose `query_id`
names no open query, whose txids are not the query's in the query's order, that
answers a RequestStatusQuery, or that breaks the table above. A receiver MUST
refuse a count of 0 or above 90, a duplicate or all-zero txid, and an unknown
state.

### 6.6 Swap payment (A → W type 0x16, W → A type 0x17)

The optional swap extension [^draft-keerthi-chandan-zeconnect-swaps] specifies
types 0x16 and 0x17 and the capability `swaps` that gates them. A wallet that
does not implement it leaves `swaps` unset and MUST refuse type 0x16 (§7).

### 6.7 Request lifecycle (types 0x18 and 0x19)

A wallet that set `lifecycle` confirms the pairing to the app, takes an end time
with each request, takes withdrawals, and answers a status query about a request
still waiting. A WalletHello that sets `lifecycle` MUST also set `queries`; a
receiver MUST refuse one that does not.

```
RequestWithdraw (0x18, A → W):  request_id [16]  a request A sent, without a result
PairingConfirmed (0x19, W → A): empty body
```

With `lifecycle` set, these bodies end with further fields, in this order.
Without it they carry none of them:

| Body | Fields added at the end |
|---|---|
| PaymentRequest (0x10) | `expires` u64 |
| SwapPaymentRequest (0x16) | `expires` u64, `owed` str16 (SWAP §2) |
| SwapPaymentResult (0x17) | `quoted` str16 (SWAP §2) |
| RequestStatusAnswer (0x13) | `provider`, `deposit_address`, `deposit_memo`, `reference`, `quoted`, each str16 (SWAP §2) |

**Pairing confirmed.**

- W MUST send PairingConfirmed once the person confirms the pairing on W, in a
  pairing of §2.2 too, before any other frame of the session. W reads no frame
  of the session until then. A W that declines sends Revoke and no
  PairingConfirmed.
- To a W that set `lifecycle`, A MUST NOT send a payment request of either kind
  until it has opened a frame from W in this session or taken W's return (§2.2).
  Until then A shows that the wallet has not confirmed: A's own confirmation
  says nothing about W's.
- Any frame of W's confirms the pairing, so A ignores a PairingConfirmed that
  opens after another frame. A MUST refuse a PairingConfirmed from a W that did
  not set `lifecycle`.

**Expiry.**

- A SHOULD set `expires` no later than the amount stays right, and at most 14
  days (R, §3) ahead. A request whose `expires` is 0 is dropped (§6.3).
- A request is expired when W's clock reads more than `expires`. W MUST NOT
  offer an expired request for approval or begin to sign it, and answers it with
  status 2.
- Expiry changes nothing once signing has begun. W then answers as it would have
  (§6.3), under the in-doubt rule.

**Withdrawal.** A MAY send RequestWithdraw for a request that has no result yet;
it MAY send it again. W acts by what it has done with the request:

- Pending, and signing not begun: W MUST take it off its approval screen,
  MUST NOT sign it afterwards, and answers it with status 2, or 1 when the
  person had already declined it.
- Signing begun, or a transaction signed: the withdrawal changes nothing. W
  answers as it would have (§6.3), under the in-doubt rule.
- Answered already: ignored.
- Never received in this session, or dropped by the re-check (§6.3): W records
  the id as seen (§6.2 rule 11), so the request is refused if it arrives later,
  and sends no answer. W answers a RequestStatusQuery for it with 6 (§6.4).

W MUST refuse a RequestWithdraw when it did not set `lifecycle`.

**Waiting.**

- To a RequestStatusQuery about a request that is pending and for which signing
  has not begun, W answers state 7: the txid is all zero, the height 0 and every
  added field empty.
- When such a request expired or was withdrawn, W answers as its result will
  say, also before that result is sent. The request still counts as pending
  until its result (§6.2 rule 12), which A accepts as any other.
- A ignores a state 7 for a request it holds a result or a txid for.
- State 7 MUST be refused from a W that did not set `lifecycle`. Such a W sends
  no answer until the request is decided.

**None of these ends a request by itself.** W's clock judges `expires`, and a
withdrawal can cross the person's approval. A MUST NOT record a request as
unpaid, or ask for the payment again, because its `expires` passed or it sent a
withdrawal. The request stays pending until a result of status 1 or 2, or an
answer of 1, 2, 5 or 6 (§6.4), says so. A withdrawn request that comes back with
status 0 was paid.

## 7. Type registry

| Type | Name | Direction |
|---|---|---|
| 0x10 | PaymentRequest | A → W |
| 0x11 | PaymentResult | W → A |
| 0x12 | RequestStatusQuery | A → W, only if W set `queries` |
| 0x13 | RequestStatusAnswer | W → A |
| 0x14 | TxStatusQuery | A → W, only if W set `queries` |
| 0x15 | TxStatusAnswer | W → A |
| 0x16 | SwapPaymentRequest | A → W, only if W set `swaps` (§6.6) |
| 0x17 | SwapPaymentResult | W → A (§6.6) |
| 0x18 | RequestWithdraw | A → W, only if W set `lifecycle` (§6.7) |
| 0x19 | PairingConfirmed | W → A, only if W set `lifecycle` (§6.7) |
| 0x20 | Revoke | either |
| 0x30 | RekeyOffer | either |
| 0x31 | RekeyAccept | either |
| 0x40..=0x4F | reserved for the access extension | only if W set its bit |

WalletHello and AppHello travel only inside handshake messages 1 and 2.

**Capabilities, not versions, gate message types.** The version byte (§2) fixes
the offer, the handshake and the frame format. Message types inside a session
are added under a WalletHello capability:

- `multiRecipient` gates a request with several payments, and `nu63` every
  payment request.
- `maxPayments` adds a WalletHello field and limits requests (§6.2 rule 10).
- `swaps` gates 0x16, and `queries` gates 0x12 and 0x14. A wallet that did not
  set `queries` MUST refuse them.
- `lifecycle` adds fields to four bodies and gates 0x18 and 0x19 (§6.7).

A receiver MUST refuse a WalletHello with an unknown capability bit (§6.1), so a
wallet that sets a bit pairs only with an app that knows it. This version is a
draft that no released wallet or app uses. Once one does, a new bit is added
only with a version byte that tells the old app to expect it. A shielded pool
that follows Ironwood is added the same way.

## 8. Privacy and Security Considerations

**What the directory sees**

- It can tell a handshake message-1 frame from other frames, because X25519
  points and ML-KEM ciphertexts are not encoded to look random.
- It links the PUT and the GET of one id, and so learns that some writer and
  some reader share a session. It sees no client address, and cannot link two
  ids by their values.
- It can link the up to 65 ids of one direction that a poll asks for together
  (§5.2), and the frames later stored under them.
- A DELETE shows that the reader kept the frame, and when. Letting frames expire
  instead would hide only that time.

**What the relay sees**

- It sees each client's address, the time of each request and that it is for
  this directory. Every mailbox operation and its answer has one size.
- A browser sends an `Origin` header, so the relay sees the client address and
  the page's site together. The relay forwards none of the page's headers to the
  gateway.
- Timing alone links two addresses, because one side's PUT and the other's GET
  of a frame follow each other. The two addresses are those of an app and its
  wallet. Neither the relay nor the directory sees a payee's address, an amount or
  a txid. Given perfect timing, these operators link
  (`model/relay.pv`):

    | Records of | Links |
    |---|---|
    | one relay carrying one side, or the directory | no address |
    | one relay carrying one side, and the directory | that side's address and its mailbox ids |
    | both relays, or one relay carrying both sides | the two addresses |
    | both relays, or one relay carrying both sides, and the directory | both addresses and their mailbox ids |
    | the directory, had both sides fetched the keys from it directly | both addresses and their mailbox ids |

- A client that can reach an anonymity network such as Tor SHOULD send all its
  Oblivious HTTP requests, the key configuration fetch included, over it. The
  relay then sees the network's exit, not the client. Without one, the timing
  link stands while the relay has few users, and no polling schedule removes it: a
  client that polls only while it is open shows when it was opened.
- A W with no relay of its own uses the relay the app named (§3.1). Whoever runs
  it, possibly the app's own operator, learns W's IP address and when W is
  active, from before the person confirms until the session ends.
- The directory sees which relay carried a request, so a relay with few users
  narrows whose it is.

**The gateway key**

- It has no forward secrecy (RFC 9458 §6.6 [^rfc9458]). Whoever holds a leaked
  gateway key and the relay's records can link addresses to mailbox ids. Frames
  stay sealed by the session.
- A client that fetched the key configuration from the directory would show its
  address shortly before its first request, and so link the two by timing. The
  relay can tell the fetch apart, and learns when a client pairs or starts
  without a stored configuration.
- A directory that stops accepting the key, shuts down or changes its address
  ends every session paired under it. Those pair again.

**Pairing**

- The confirmation code exposes someone who used the offer before W. It also
  exposes someone who replaced the offer and pairs with A in W's place, except
  one time in 10⁶ (§4.5). Both need the person to compare the two codes.
- On Android the application id is not authenticated. Where the wallet is not
  installed, an app installed under the wallet's id receives the offer (§2.1). A
  can check the receiving package's signing certificate before starting the
  intent.
- A pairing in progress is not saved (§3), because a restored copy could accept
  a second message 1 for one offer. An app or web page stopped before the
  pairing ends starts again with a new offer.
- `app_name` is not authenticated: any program can use another's name. The
  confirmation code shows that W is paired with the program that showed the
  offer, not who made it.

**Pairing without a compared code (§2.2)**

- A confirms only a session W approved (`model/handoff.pv`): its offer reaches
  only W, and `ret` is bound to the session's `sas`.
- W has no such assurance. An app that names A's `return_link` in its own offer
  is approved under A's name, and W learns nothing of A's refusal.
- On Android the operating system names the app that started W. On iOS the host
  W shows is the app's own claim, and a web page or a message can also open W's
  link. The wakes then bring A itself to the front. W's screen therefore
  MUST NOT say that the app was opened from that host.
- An app that sends a wake makes a side read the mailbox early, and can bring it
  to the foreground. It learns nothing and changes no state. Without the offer
  it cannot redirect W's wake, because message 0 names the link under the
  offer's key.
- Any app on the device can end such a pairing by sending W a second offer. The
  person pairs again.

**Keys**

- X-Wing is an Independent Submission draft, not an IETF standard. Its security
  proof is published [^xwing-proof].
- The current epoch has no forward secrecy: saved state taken from a device
  opens the recorded frames of that epoch. An epoch lasts until both sides have
  been online for a rekey (§5.3).
- When a RekeyAccept expires unread, the offerer receives nothing the accepter
  sends in the new epoch until it sends its offer again, up to `RESEND` after
  the offer. Frames older than R are then lost.

**What a paired app can do and learn**

- It can send up to 1024 requests that wait for an answer (§6.2 rule 12). None
  is paid without the person's approval. The person can end the session.
- W can approve a request for as long as it holds it. With a W that set
  `lifecycle`, `expires` or a withdrawal ends that (§6.7). Otherwise only Revoke
  does.
- A TxStatusQuery MAY name any txid (§6.5). Transaction ids are public, so an
  app that asks about all of them, 90 per query, learns the receipts of the
  session's account. It learns no other account, no memo and no sender, so a payee
  app cannot match a payment by its memo over this session. A wallet
  can answer 4 (unread) beyond a limit it sets, and can tell the person at
  pairing what the app can learn.
- A status answer (§6.4, §6.5) is the wallet's word about its own history, not a
  proof about the chain. A query tells the wallet which transactions A cares
  about.
- W's core accepts a RequestStatusQuery for any request id (§6.4). A wallet
  answers from what this session received. One that answers from a record shared
  across sessions tells a second app about a request the first app sent, given
  its 128-bit id.
- A wallet that sets `swaps` pays transparent deposits to a third-party
  provider. SWAP §3 states what that discloses.

**Denial of service**

- PUTs carry no credential and no proof of work. The reference directory holds
  at most `--max-frames` frames (100 000 by default) and answers 503 when full.
  Clients that fill it (about 530 MB of requests at the default) block every new
  frame until older ones pass R. Frames already held are still read.
- The relay can limit only the rate of a client address. The reference front
  (`tls-front/`) does so with `--upload-rate`, which does not bound many
  addresses.
- The reference directory and relay (`mailbox/src/http.rs`) serve at most 1024
  connections at once. A request head must arrive within 10 s in at most 16 KiB
  and 32 fields, and a body within 10 s and at most one encapsulated request
  plus one byte. A connection closes 120 s after it opens.


# Rationale

- **Hybrid key agreement.** X-Wing is secure if SHA3 is secure and either X25519
  or ML-KEM-768 is (X-Wing §6 [^xwing]). X25519 covers a flaw in the newer
  scheme.
- **One offer, no account.** Nothing is registered anywhere (§2).
- **Committed confirmation code.** An active attacker cannot choose a key after
  seeing the other side's, so the two codes match only by chance (§4.4).
- **Fixed frames and a blind directory.** Neither ids nor sizes link two frames
  (§3, §5.2).
- **Oblivious HTTP as the floor, Tor above it.** Requiring Tor would shut out
  clients that cannot run it, such as a page in an ordinary browser. Oblivious
  HTTP hides client addresses from the directory only while the two operators do
  not collude, and hides no timing from the relay (§8).
- **The wallet decides and acts.** A compromised app cannot make a payment
  without the person's approval in the wallet.
- **One version identifier.** A changed layout is a new version, which the old
  one refuses. An attacker has no negotiation to steer.
- **Capabilities, not versions, for message types.** A wallet that predates a
  message type never receives it (§7).
- **No custom URL scheme for the same-device handoff.** Any app can register a
  scheme (§2.1).
- **A directory that keeps no record of deleted ids.** The session already
  refuses replays (§3), and the directory would have to remember every id.
- **Orchard receivers only.** From NU8 a payer holding Orchard or Ironwood funds
  cannot pay a Sapling-only payee (ZIP 219 [^zip-0219]). One such payee would
  make a whole request unpayable.
- **No transparent recipients.** A transparent output publishes its recipient
  and amount. The person can pay such a payee from the wallet itself. An
  extension under its own capability can add one, as swaps do
  [^draft-keerthi-chandan-zeconnect-swaps].
- **Status and amount in one answer.** Both are read in one pass of the wallet's
  history, so they cannot disagree (§6.5).

## Related work

Each design is described at the revision named in [References](#references).

- **ZIP 321 URIs** [^zip-0321] return nothing to the app. zeconnect carries one
  as its request (§6.2).
- **Wallet-to-Wallet Messaging** [^w2w] exchanges encrypted Envelopes through
  mailboxes over an anonymity network. It can carry a ZIP 321 request from an
  app, but its payloads include no payment result.
  - Its key agreement is Orchard's Pallas Diffie-Hellman, not post-quantum. It
    states "There is no forward secrecy". Any holder of the wallet's incoming
    viewing key can read, fetch and send in every Conversation started with its
    addresses. Envelopes do not authenticate their sender.
  - Its server list is not yet specified; an open pull request proposes one
    [^w2w-servers].
- **Zunker Post** [^zunker-post] implements it, with mailbox servers reached
  over Tor. Its post-quantum Pairwise Conversations are an open pull request
  [^zunker-post-pq].
- **Zunker Cosign** [^zunker-cosign] carries messages between the cosigners of a
  ZIP 48 threshold wallet, who each hold Zcash keys. It signs with a hybrid
  Ed25519 and ML-DSA-65 identity and encrypts with X-Wing under long-term keys.
  It has no forward secrecy.
- **An injected browser provider** [^window-zcash], proposed as an issue,
  defines `window.zcash` for browser extensions and desktop bridge agents. It
  specifies no transport to a wallet on another device.
- **WalletConnect v2** [^walletconnect] keeps one X25519-derived key for the
  session's life, with no rekey and no post-quantum key agreement. Its relay
  requires a project ID and sees each client's identity key and address, the
  topic, a tag naming the RPC method, and the unpadded message size.
  - Account ids follow CAIP-10 [^caip-10], at most 128 characters. A Unified
    Address with Orchard, Sapling and transparent receivers has 213.
  - A Zcash profile over it [^noir] accepts longer ids when both peers do, and
    returns a payment's transaction id. It requires a balance method and signs
    messages with a transparent secp256k1 key. Its own status table lists no
    wallet verified over WalletConnect.
- **Nostr Wallet Connect** [^nip-47] puts the client's secret key in the
  connection URI and encrypts with NIP-44 between static keys. NIP-44 lists no
  forward secrecy and no post-quantum security among its limitations [^nip-44].
  Relays see public keys, event kinds and timing.
- **Solana Mobile Wallet Adapter** [^mwa] associates through a QR code or intent,
  then agrees an ephemeral P-256 key. The wallet is not authenticated cryptographically. A
  session lasts as long as its connection. It is not post-quantum and not
  store-and-forward.
- **Async Payjoin** [^bip-0077] is the structure §3 and §3.1 follow: a
  store-and-forward directory behind an Oblivious HTTP relay, with fixed-size
  encrypted messages. zeconnect derives a new id for every frame from session
  secrets, uses an X-Wing HPKE suite, and adds deletion, retention and a
  long-lived session.
- **QRL Connect** [^qrl-connect] pairs an app and a wallet by QR code over a
  relay, using ML-KEM-768 alone, with a secret from the QR code as the HKDF salt.
  Its relay buffers a message for up to 5
  minutes; a zeconnect directory holds a frame for at least 14 days (§3).
- **Committed confirmation codes** follow ZRTP, RFC 6189 §4.4.1.1 and §7
  [^rfc6189].


# Reference Implementation

The reference implementation is the zeconnect repository [^zeconnect], licensed
under either the MIT or the Apache-2.0 license:

- `core/`: Rust implementation of §1–§7.
- `ffi/`: the task-level binding over `core` (uniffi), with its Dart binding in
  `dart/zeconnect_wallet`.
- `mailbox/`: the directory and relay of §3 and §3.1, which answer browsers'
  cross-origin requests. The relay forwards to one configured directory. It does
  not serve the `{base}/{relay}` form.
- `web/`: the app side for web pages, the core compiled to WebAssembly with a
  `fetch` mailbox client.
- `diff/`: a second implementation in Python, from this document.
  `connect_ref.py` covers the offer, handshake, bodies and ZIP 321 [^zip-0321]
  grammar, `session_ref.py` §5, and `ohttp_ref.py` §3.1. `run.sh` compares each
  with the Rust core on generated inputs.
- `model/`: ProVerif [^proverif] models. `model/connect.pv` covers the pairing,
  the handshake, both hellos, a request with its request code, a status query, a
  rekey offered by either side with the tie rule, the re-sent offer and the
  re-sent accept (§5.3), the first message each way of the new epoch, and a
  Revoke on the previous epoch's chain (§5.4). `model/handoff.pv` covers §2.2,
  `model/ohttp.pv` §3.1, and `model/relay.pv` the table of §8. `model/run.sh`
  runs them and weakened variants, each with the result it must give.

Status of the implementation:

- It has had no external audit. The evidence is the ProVerif models, the second
  implementation and the published vectors below.
- One developer maintains it and wrote both implementations and the models. They
  catch mistakes in code better than a misreading of this document.
- The author runs both the relay and the directory of the deployed route, so
  that operator could link an app's address to its wallet's, and each to its
  mailbox ids. Clients can be given a relay of their own (§3.1), but that
  directory admits only the author's relay. The trust assumption that different
  parties run them does not hold there today.
- One wallet integration exists, in the author's branch of Vizor and in the
  unofficial testnet wallet built from it. No wallet for real money has released
  it.

`core/Cargo.toml` pins the Rust dependencies exactly, among them `libcrux-kem`,
`libcrux-chacha20poly1305`, `libcrux-hkdf`, `libcrux-sha2`, `hpke-rs` and
`zip321`. `diff/requirements.txt` pins the Python ones: `cryptography`,
`kyber-py` and `dilithium-py`.


# Test Vectors

In `core/tests/vectors/`:

| File | Content | Source |
|---|---|---|
| `connect-v1.json` | offers, handshakes, confirmation codes and session frames from recorded random draws, with the lifecycle of §6.7 in the cases that set it; request bodies and their verdicts (`requests`); decimals of `owed` and `quoted` (`asset_amounts`) | generated by `core/examples/gen_vectors.rs` |
| `ohttp-python.json` | Oblivious HTTP requests made by the Python implementation | `diff/ohttp_ref.py` |
| `xwing-draft06.json` | X-Wing key generation, encapsulation, decapsulation | draft-connolly-cfrg-xwing-kem-06 [^xwing-06] Appendix C, unchanged in -11 |
| `acvp-mlkem768.json` | ML-KEM-768 key generation, encapsulation, decapsulation and key checks | NIST ACVP-Server [^acvp], FIPS 203 [^fips203] |
| `wycheproof-x25519.json`, `wycheproof-chacha20poly1305.json`, `wycheproof-hkdf-sha256.json` | edge cases of the primitives | C2SP Wycheproof [^wycheproof] |
| `ua-revisions.json` | Unified Address revisions 0 and 2 and the other address kinds, their outcomes under §6.1 and §6.2, the encoding a request carries, and their outcomes as a session address (access extension) | generated |
| `offer-urls.json` | `relay` and `ohttp_relay` strings and their verdicts under the URL rule of §2 | written from §2 |
| `txid-order.json` | txid byte order | `zcash_primitives` test data |
| `shown-text.json` | the characters of §6.2 rule 8, and texts with their verdicts as a label or name and as a memo | the characters from Unicode 17.0 [^ucd-derived], the texts written from §6.2 |
| `link-prefix.json` | `link_prefix` and `return_link` strings and their verdicts under §2.1 and §6.1 | written from §2.1 |



# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^draft-keerthi-chandan-zeconnect-swaps]: [Draft ZIP: zeconnect Swap Payments](SWAP.md)

[^zeconnect]: [zeconnect reference implementation](https://github.com/zeconnect/zeconnect)

[^zip-0219]: [ZIP 219: Disabling Addition of New Value to the Sapling Chain Value Pool](https://zips.z.cash/zip-0219)

[^zip-0244]: [ZIP 244: Transaction Identifier Non-Malleability](https://zips.z.cash/zip-0244)

[^zip-0273]: [ZIP 273: Post-Quantum Transparent Protocol, draft](https://zips.z.cash/zip-0273)

[^zip-0302]: [ZIP 302: Standardized Memo Field Format](https://zips.z.cash/zip-0302)

[^zip-0316]: [ZIP 316: Unified Addresses and Unified Viewing Keys](https://zips.z.cash/zip-0316)

[^zip-0320]: [ZIP 320: Defining an Address Type to which funds can only be sent from Transparent Addresses](https://zips.z.cash/zip-0320)

[^zip-0318]: [ZIP 318: Orchard to Ironwood Migration](https://zips.z.cash/zip-0318)

[^zip-0321]: [ZIP 321: Payment Request URIs](https://zips.z.cash/zip-0321)

[^zip-0326]: [ZIP 326: NU6.3 Consequences for Wallets](https://zips.z.cash/zip-0326)

[^rfc3986]: [RFC 3986: Uniform Resource Identifier (URI): Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986.html)

[^rfc4648]: [RFC 4648: The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.html)

[^rfc5869]: [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html)

[^rfc6189]: [RFC 6189: ZRTP: Media Path Key Agreement for Unicast Secure RTP](https://www.rfc-editor.org/rfc/rfc6189.html)

[^rfc7748]: [RFC 7748: Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748.html)

[^rfc8439]: [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html)

[^rfc9110]: [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)

[^rfc9180]: [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)

[^rfc9292]: [RFC 9292: Binary Representation of HTTP Messages](https://www.rfc-editor.org/rfc/rfc9292.html)

[^rfc9458]: [RFC 9458: Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458.html)

[^rfc9540]: [RFC 9540: Discovery of Oblivious Services via Service Binding Records](https://www.rfc-editor.org/rfc/rfc9540.html)

[^fips203]: [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)

[^xwing]: [draft-connolly-cfrg-xwing-kem-11: X-Wing: general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

[^xwing-06]: [draft-connolly-cfrg-xwing-kem-06: X-Wing: general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-06)

[^xwing-proof]: [Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, and Bas Westerbaan. "X-Wing: The Hybrid KEM You've Been Looking For". IACR Communications in Cryptology, 2024](https://doi.org/10.62056/a3qj89n4e)

[^hpke-pq]: [draft-ietf-hpke-pq-05: Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)

[^pqnoise]: [Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe, and Fiona Johanna Weber. "Post Quantum Noise". ACM CCS 2022. Cryptology ePrint Archive, Paper 2022/539](https://eprint.iacr.org/2022/539)

[^noise]: [The Noise Protocol Framework, revision 34](https://noiseprotocol.org/noise.html)

[^ucd-derived]: [Unicode Character Database 17.0.0, DerivedCoreProperties.txt](https://www.unicode.org/Public/17.0.0/ucd/DerivedCoreProperties.txt)

[^zcash_address]: [zcash_address 0.15.1, src/constants.rs](https://docs.rs/crate/zcash_address/0.15.1/source/src/constants.rs)

[^zcash_primitives-data]: [zcash_primitives 0.26.4, src/transaction/tests/data.rs](https://docs.rs/crate/zcash_primitives/0.26.4/source/src/transaction/tests/data.rs)

[^android-intent]: [Android API reference: Intent](https://developer.android.com/reference/android/content/Intent)

[^android-package-visibility]: [Android developers: Package visibility filtering on Android](https://developer.android.com/training/package-visibility)

[^android-launched-from]: [Android API reference: Activity.getLaunchedFromPackage()](https://developer.android.com/reference/android/app/Activity#getLaunchedFromPackage())

[^android-share-identity]: [Android API reference: ActivityOptions.setShareIdentityEnabled(boolean)](https://developer.android.com/reference/android/app/ActivityOptions#setShareIdentityEnabled(boolean))

[^apple-universal-links]: [Apple Developer Documentation: Supporting universal links in your app](https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app)

[^apple-open-url]: [Apple Developer Documentation: UIApplication open(_:options:completionHandler:)](https://developer.apple.com/documentation/uikit/uiapplication/open(_:options:completionhandler:))

[^proverif]: [ProVerif: Cryptographic protocol verifier in the formal model](https://bblanche.gitlabpages.inria.fr/proverif/)

[^acvp]: [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server)

[^wycheproof]: [C2SP Wycheproof](https://github.com/C2SP/wycheproof)

[^bip-0077]: [BIP 77: Async Payjoin, bitcoin/bips at c1adae92e056](https://github.com/bitcoin/bips/blob/c1adae92e056/bip-0077.md)

[^w2w]: [Draft ZIP: Wallet-to-Wallet Messaging, zcash/zips pull request #1435 at 312dace](https://github.com/zcash/zips/pull/1435)

[^zunker-post]: [Zunker Post, zunkerlabs/post at d5907964732e](https://github.com/zunkerlabs/post/tree/d5907964732e)

[^zunker-post-pq]: [Post-quantum Pairwise Conversations, zunkerlabs/post pull request #30](https://github.com/zunkerlabs/post/pull/30)

[^zunker-cosign]: [Zunker Cosign, zunkerlabs/cosign at 165aafa3f5a4](https://github.com/zunkerlabs/cosign/tree/165aafa3f5a4)

[^window-zcash]: [Standardized In-Browser Web3 Provider (window.zcash), zcash/zips issue #1483](https://github.com/zcash/zips/issues/1483)

[^walletconnect]: [WalletConnect v2 specifications, WalletConnect/walletconnect-specs at ecbbf6e11468](https://github.com/WalletConnect/walletconnect-specs/tree/ecbbf6e11468)

[^caip-10]: [CAIP-10: Account ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/main/CAIPs/caip-10.md)

[^noir]: [Zcash wallet adapter, NoirWallet/zcash-wallet-adapter at 4ee626c](https://github.com/NoirWallet/zcash-wallet-adapter/tree/4ee626c)

[^nip-47]: [NIP-47: Nostr Wallet Connect](https://github.com/nostr-protocol/nips/blob/master/47.md)

[^nip-44]: [NIP-44: Encrypted Payloads (Versioned)](https://github.com/nostr-protocol/nips/blob/master/44.md)

[^mwa]: [Mobile Wallet Adapter 2.0 specification](https://solana-mobile.github.io/mobile-wallet-adapter/spec/spec.html)

[^w2w-servers]: [Wallet-to-Wallet Messaging: specify the Server List, zcash/zips pull request #1490](https://github.com/zcash/zips/pull/1490)

[^qrl-connect]: [QRL Connect, DigitalGuards/myqrlwallet-connect at 868189d9bd33](https://github.com/DigitalGuards/myqrlwallet-connect/tree/868189d9bd33)
