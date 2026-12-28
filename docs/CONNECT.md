    ZIP: Unassigned
    Title: zeconnect: Private Post-Quantum Sessions between Apps and Zcash Wallets
    Owners: Kamal Keerthi Chandan <chandan.kvkk@gmail.com>
    Status: Draft
    Category: Standards / Wallet
    Created: 2026-11-25
    License: MIT


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to
be interpreted as described in BCP 14 [^BCP14] when, and only when, they appear
in all capitals.

"Refused" means the input is not acted on; where a refusal is answered (a
payment result of status 2, a request state of 6), the section names the
answer.

The terms below are to be interpreted as follows:

App (A)
:   The program that asks for payments and never holds spending keys.

Wallet (W)
:   The program that holds the keys, shows its own approval screen, and builds,
    proves, signs and broadcasts.

Offer
:   The text A shows W once, by camera, OS intent or link (§2).

Directory
:   The mailbox server that stores fixed-size frames by id (§3).

Relay
:   The Oblivious HTTP relay in front of the directory (§3.1).

Epoch
:   The keys between two rekeys of a session (§5).

Offer version byte `0x03` (§2) is the one version identifier of the wire
format: it fixes the offer, the handshake and the frame format. The `0x01`
that begins each frame's associated data (§5.2), the text prefix
`zeconnect1:` (§2) and the `zeconnect/v1/` labels are constants of this
version, not version numbers of their own.

A section of this document is cited as §n, for example §6.2.1. "SWAP §n"
names section n of the zeconnect swap extension
[^draft-keerthi-chandan-zeconnect-swaps]. A section of another document is
cited with that document's name, for example RFC 9458 §3.2 [^rfc9458].

File paths in code font, such as `core/` or `model/connect.pv`, name files in
the reference implementation repository [^zeconnect] (see
[Reference Implementation]).


# Abstract

This ZIP specifies zeconnect, a protocol by which an app that holds no Zcash
key asks a Zcash wallet to make shielded payments and learns what became of
them. The app shows a one-time pairing offer, as a QR code or, on the same
device, through an Android intent or an iOS Universal Link. The wallet
answers with a handshake following the post-quantum Noise pattern pqNK over
the X-Wing hybrid KEM (X25519 and ML-KEM-768), and the person confirms the
pairing by comparing a six-digit code or, on one device, by approving it in
the wallet. The session carries ZIP 321 [^zip-0321] payment requests, including requests
that pay several recipients in one shielded transaction, the wallet's
results, and status queries. The wallet shows its own approval screen and
alone builds, proves, signs and broadcasts; only Orchard receivers are
paid, into the Ironwood pool.

Messages are end-to-end encrypted 4096-byte frames under single-use ids that
only the two sides can derive, held by a mailbox directory reached through an
Oblivious HTTP relay, so that when different parties run the two, neither
sees both a client's address and its mailbox ids; both still observe timing. Recorded traffic stays
confidential against a future quantum adversary while ML-KEM-768 holds. A
paired app can learn which of the transactions it names are in the wallet's
history and what each added to the account used for the session.


# Motivation

A ZIP 321 [^zip-0321] URI travels one way: the app that made it learns
nothing of whether, how or in which transaction it was paid, and nothing
travels back over it. An app that needs outcomes either holds a viewing key,
which reveals far more than the one payment, or asks the person to copy a
transaction id back.

zeconnect gives the app a session with the wallet instead. Pairing is done
once, by a single offer. Requests and results then travel end-to-end
encrypted as fixed-size frames under ids only the two sides can derive,
through a directory reached via an Oblivious HTTP relay (§8 lists what
timing still shows). Key agreement is hybrid (X-Wing), so recorded
traffic stays confidential if ML-KEM-768 holds against a future quantum
adversary.


# Privacy Implications

This section is an overview of what each party can learn; §8 states the
limits in detail.

**Trust assumptions.** The offer channel (camera, OS intent, Universal Link) is
trusted for pairing. The Oblivious HTTP relay and the directory are operated
by different parties that do not share their records. The wallet's device is
trusted with the keys and the approval screen: a compromised app can ask for
a payment but cannot make one without the person's approval on the wallet.

- **Directory.** It sees fixed-size frames under ids that are used once and
  derived from secrets of the session, so it cannot link two frames of a
  session by their ids or tell message types apart by size. By timing it
  can: a reader asks for up to 65 coming ids of one direction at once when it
  starts (§5.2), and a directory that groups those requests links the frames
  later stored under them (§8). It sees the
  timing of each PUT, GET and DELETE, which shows when a reader saved a
  frame, and it can tell a handshake message-1 frame from other frames,
  because X25519 points and ML-KEM ciphertexts are not encoded to look
  random. Clients reach it only through Oblivious HTTP, so it learns no
  client address; the gateway's key configuration too is fetched through
  the relay (§3.1).
- **Relay.** It sees each client's address, the time of each request and that
  the request is for this directory, but no mailbox id and no frame; every
  mailbox operation and its answer has one size, and the fetch of the key
  configuration is a separate request the relay can tell apart. A client in a
  web browser also names its page's site in each request (`Origin`, §8). The gateway's key configuration has no
  forward secrecy: a leaked gateway key, together with the relay's records,
  links client addresses to mailbox ids. Frames stay sealed by the session.
- **Offer channel.** Whoever sees the offer before the wallet uses it can pair
  with the app in the wallet's place; the confirmation code exposes this only
  when the person compares the two codes. On Android, where the wallet is
  not installed, an app installed under the wallet's application id receives
  a same-device offer. An app that hands the wallet an offer learns the
  wallet's name, network and capabilities once the wallet starts the
  handshake, before the person confirms.
- **The paired app.** It learns the results of its own requests and, for any
  transaction id it names, whether that transaction is in the wallet's history
  and what it added to the account the wallet uses for the session. Pairing
  grants this view of the wallet's history; a wallet can narrow it by
  answering "unread" beyond a limit it sets. Answers are the wallet's
  statements, not proofs about the chain.
- **The chain.** Every payment goes to an Orchard receiver, paid into the
  Ironwood pool (§6.2);
  how the wallet funds the transaction is its own choice. Notes spent from
  another pool make the amount that crosses public [^zip-0318]. A transaction's
  number of Actions is public, and one that pays n recipients has at least n
  outputs, so the chain shows an upper bound on how many people a request
  paid. Each payee sees the same transaction, and so learns that bound too.
  The optional swap
  extension [^draft-keerthi-chandan-zeconnect-swaps] is the one path on which
  a paired wallet pays a transparent output; a wallet that does not implement
  it carries no swap.
- **Quantum adversary.** Session keys, rekeys and the Oblivious HTTP suite all
  use X-Wing, so traffic recorded today stays confidential while ML-KEM-768
  holds. X-Wing is an Independent Submission draft, not an IETF standard; its
  security proof is published [^xwing-proof]. This covers what the app and the
  wallet say to each other. The payment on chain has the protection of
  Zcash's own cryptography, no more.


# Requirements

Each goal names the sections that meet it.

- The app needs no Zcash key, neither spending nor viewing. The wallet shows
  every payment on its own approval screen and alone builds, proves, signs
  and broadcasts it (§6.2, §6.3).
- The app learns the outcome the wallet reports for each request, including
  the transaction that paid it, or that the outcome is in doubt. It can ask
  again later when the wallet declares `queries`. The person copies nothing
  between the two programs (§6.3, §6.4, §6.5).
- One request pays several recipients in one shielded transaction, and such
  a request never travels as a plain `zcash:` URI (§6.2 rules 4, 5, 9 and 10).
- Only Orchard receivers are paid; Sapling, transparent and TEX ones are not,
  decided by receiver typecode (§6.2 rules 1, 7 and 9).
- Pairing takes one offer and no account, across devices by QR code or on one
  device by an operating-system handoff (§2, §2.1, §2.2).
- The person confirms each pairing, by comparing a short code or by an
  approval on the wallet that the operating system returns to the app alone,
  so that a party that saw or replaced the offer is exposed (§2.2, §4.4,
  §4.5); §8 states the limits of the same-device form.
- Recorded traffic stays confidential against a future quantum adversary,
  and authentication uses no classical-only signature (§1, §4, §5.3).
- Sessions rekey: traffic of the epochs before the last completed rekey stays
  secret if a device's saved state is later compromised, apart from frames
  still unread; traffic of the current epoch does not (§4.5, §5.3, §8).
- No single server learns both a client's address and its mailbox ids when
  different parties run the relay and the directory, and
  the directory cannot link frames by id or tell message types by size (§3,
  §3.1, §5.2).
- The two sides need not be online at the same time, within the directory's
  retention period; a lost answer, a crash or a repeated fetch neither loses
  nor duplicates a message (§3, §5.2, §5.3).
- One version identifier fixes the offer, the handshake and the frame format;
  capabilities that the wallet declares add message types and fields inside a
  session (§2, §6.1, §7).


# Specification

## 1. Primitives

| Name | Definition | Sizes (bytes) |
|---|---|---|
| `KEM` | X-Wing, draft-connolly-cfrg-xwing-kem-11 [^xwing] (X25519 + ML-KEM-768) | sk 32 (seed), pk 1216, ct 1120, ss 32 |
| `H(x)` | SHA-256 | 32 |
| `HKDF(salt, ikm, info, L)` | HKDF-SHA256, RFC 5869 [^rfc5869] | L |
| `AEAD(k, n, ad, pt)` | ChaCha20-Poly1305, RFC 8439 [^rfc8439], nonce = 4 zero bytes <code>&#124;&#124;</code> u64(n) | tag 16 |

`KEM` encapsulation and decapsulation fail when the X25519 shared secret
is all zero (a small-order X25519 point, RFC 7748 §6.1 [^rfc7748]), which draft-11
itself does not check; the message carrying it MUST be refused.

No (key, nonce) pair is ever used twice while the saving rules of §3 are
kept: session and message-0 keys seal
one message each with n = 0; handshake keys use the counter in §4.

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

URL rule, for `relay` and `ohttp_relay`: the scheme is `https://`, in
lower case (development builds MAY also accept `http://`), with a non-empty
host, an optional port of one to five digits in 1..=65535,
no userinfo, and no backslash, whitespace or control character. `relay`
is moreover an origin: no path, query or fragment, not even a lone `/`, so
`{relay}/m/…` (§3) and `{relay}/.well-known/ohttp-gateway` (§3.1) join one
way. `ohttp_relay` is the full URL a request is POSTed to by a client
that has no relay of its own (§3.1); a fragment in it is not sent. `app_name`
is what A calls itself before the handshake and is not compared with the
`app_name` of the AppHello (§6.1), which has its own limit. A version
other than 0x03 MUST be refused.

The offer is shown as a QR code (cross device) or passed in a Universal Link
/ explicit intent (same device, §2.1) as the text `zeconnect1:` followed by
base64url without padding of `offer`, in canonical form: the unused low
bits of the last character are zero (RFC 4648 §3.5 [^rfc4648]), and other text is
refused. Trailing bytes after `app_name` MUST be refused.

The offer text is therefore 181..=955 ASCII characters: the 11-character
prefix and 170..=944 characters of the alphabet `A-Z a-z 0-9 - _`, the
base64url lengths of a 127..=708-byte `offer` (the shortest has both URLs
at the URL rule's shortest, `https://` and a one-byte host, 9 bytes). No
base64url text has a length of 1 modulo 4.

The offer is a one-time secret: whoever holds it can complete pairing until
A accepts the first valid message 1 or the offer expires. A MUST accept at
most one message 1 per offer. `expiry` MUST be 1..=300 s after creation. W
MUST refuse an offer whose `expiry` is more than 600 s after its own clock
(300 s of lifetime and 300 s by which A's clock may run ahead). After
`expiry` by its own clock, A MUST refuse message 1, and W messages 0 and 2.

### 2.1 Same-device handoff

When A and W run on the same phone, A hands W the offer text directly
instead of showing a QR code. The channel is the operating system's, and
§8 trusts it for pairing; each platform form below delivers the offer to
the one wallet A names and to no other app.

**Which wallets.** A ships a registry of the wallets it offers this to.
Each entry holds the wallet's display name, its Android application id,
its iOS link prefix (below), and whether the wallet takes the pairing of
§2.2. A MUST NOT learn a package or a host from
the network, from an offer, from a peer, or by querying the device for
apps that declare the action below: any installed app can declare it, and
whoever receives the offer can complete pairing (§2). A wallet publishes
its application id, its link prefix and whether it takes §2.2; A adds them
to the registry in a release.

**Android: explicit intent.**

| Field | Value |
|---|---|
| action | `zeconnect.action.PAIR` |
| package | the wallet's application id, from the registry |
| extra `zeconnect.extra.OFFER` | the offer text, a `String` |
| data, type, other extras | none |

- A MUST set the wallet's package (`Intent.setPackage` [^android-intent]) or component
  (`Intent.setComponent`) and start it with `startActivity`. A MUST NOT send
  the offer in an intent without a package or component, in a broadcast,
  in a chooser, on the clipboard, or in the intent's data URI.
- A declares the action in its manifest's `<queries>`
  [^android-package-visibility] (`<intent><action
  android:name="zeconnect.action.PAIR"/></intent>`), which Android 11 and
  later need before `resolveActivity` can see another app's activity. When
  the explicit intent resolves to nothing, A says that the wallet is not
  installed and does not start the intent.
- W declares an activity with an intent filter for the action and the
  category `android.intent.category.DEFAULT`; `startActivity` adds that
  category to the intent. Receiving an intent from another app needs
  `android:exported="true"`, so any installed app can send W this action:
  W treats the extra as untrusted input. W reads the extra only as a
  `String` and checks it with the offer-text rule above before the core
  reads it, except that the extra may instead be exactly `wake_text`
  (§2.2). When the extra is missing, is not a `String`, or fails the
  check, W does not pair and shows its connect screen with a refusal.
- The activity starts in A's task. A W that keeps one running instance
  forwards the offer to it in its own task (for example a non-UI activity
  that starts W's main activity with `FLAG_ACTIVITY_NEW_TASK |
  FLAG_ACTIVITY_SINGLE_TOP` and finishes), so the offer does not reach a
  second copy of W inside A's task.
- W MAY start the handshake (§4) when a valid offer arrives, without a
  further tap. The person's consent is the confirmation code (§4.4):
  nothing is stored and no request is accepted before it. Starting at once
  sends message 1 to the relay the offer names, so the sender of the intent,
  which holds the offer, reads W's WalletHello (§6.1) before the person has
  confirmed.

**iOS: Universal Link.**

```
link = link_prefix || "#" || offer_text
link_prefix = "https://" host path        declared by the wallet
host = label *( "." label )                no port, no userinfo
label = 1*63( a-z / 0-9 / "-" ), not starting or ending with "-"
path = 1*( "/" 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" ) )
```

For example `https://wallet.example/zeconnect/pair#zeconnect1:AQ…`.

- The offer travels in the fragment. A fragment is separated from the URI
  before it is dereferenced (RFC 3986 §3.5 [^rfc3986]), and an HTTP request's target
  URI excludes it (RFC 9110 §7.1 [^rfc9110]), so no web server receives the offer
  when the link is opened in a browser. Every character of the offer text
  is allowed in a fragment without percent-encoding (RFC 3986 §3.5:
  `fragment = *( pchar / "/" / "?" )`; `pchar` includes `unreserved` and
  `":"`); A MUST NOT percent-encode it, and W MUST refuse a fragment that is
  not exactly an offer text or `wake_text` (§2.2).
- W claims the host: its entitlement lists `applinks:<host>`, and
  `https://<host>/.well-known/apple-app-site-association` [^apple-universal-links] (served over
  https, no redirects) lists W's app id with a component matching `path`.
  A MUST NOT offer the iOS form for a wallet until both are in place.
- A opens the link only as a Universal Link
  (`UIApplication.open(_:options:)` [^apple-open-url] with `universalLinksOnly`), so iOS
  never hands it to Safari; a `false` completion means the wallet is not
  installed or has not claimed the link, and A says so.
- Opened any other way while W is not installed, the link loads
  `https://<host><path>` in the browser, and the fragment stays in the
  browser on the device. The page at `path` SHOULD say that the wallet is
  not installed and where to get it, and MUST NOT run script that reads
  the fragment or sends it anywhere.
- W accepts a link only when it starts with exactly its own `link_prefix`
  followed by `#`, and checks the rest with the offer-text rule above or
  takes it as a wake when it is exactly `wake_text` (§2.2).
  Everything after that is as for Android.

A custom URL scheme is not a handoff: any app can register one, and iOS
and Android do not say which app receives it.

### 2.2 Same-device pairing without a compared code

A pairing started by §2.1 MAY replace the comparison of §4.4 with an
approval on W and a return to A that the operating system delivers only
to A. A takes part only with a wallet whose registry entry (§2.1) says it
takes this section; W takes part only when it set `handoffReturn` in its
WalletHello (§6.1) and A then sent `return_link` in its AppHello. W MUST set
`handoffReturn` only in a pairing whose offer arrived by §2.1 and, on
Android, whose launching package is known (below); it leaves the bit clear
for an offer it scanned. When the bit is clear, A sends no `return_link` in
its AppHello and both sides show the code of §4.4, whatever message 0
carried.
`model/handoff.pv` models this section in its iOS form, where the return is a
link any app can open and W shows a host A wrote; the Android form below gives an
attacker less.

```
ret       = H("zeconnect/v1/handoff-return" || sas)        sas of §4.4
ret_text  = "zeconnect1r:" || base64url(ret)                no padding, 55 characters
wake_text = "zeconnect1w"                                   11 characters
```

**Turns.** Each side reads and writes the mailbox for the handshake only
while it is in the foreground, and hands the turn to the other side with
a wake: the link or intent that reaches the other side, carrying
`wake_text`. The exchange is:

1. A PUTs message 0, which carries `return_link` (§4.1), and once the
   directory has answered 201 hands W the offer (§2.1).
2. W GETs message 0 and PUTs message 1, and once the directory has
   answered 201 wakes A.
3. A GETs message 1 and PUTs message 2, and once the directory has
   answered 201 wakes W.
4. W GETs message 2, asks the person to approve (below), and on approval
   returns `ret_text` to A.
5. A confirms the pairing on `ret_text`, with no mailbox operation.

A side opens a wake only after the PUT before it is stored, so the frame
is readable when the other side looks. After opening a wake, a side
performs no mailbox operation for the pairing until it is in the
foreground again; a DELETE of a handshake frame (§3) waits until then.

A wake carries no value and is not authenticated: any app can open either
side's link or send either intent. A wake only makes its receiver GET the
handshake id it expects next for its one pairing of this section in
progress. A wake with no such pairing changes nothing; one that finds the
id empty (404) changes nothing, and the receiver keeps looking while it
is in the foreground. A side in the foreground with a pairing in progress
MAY poll without a wake. When a wake cannot be delivered (iOS opens no
app; the explicit intent resolves to nothing) the side that opened it
discards the pairing. The offer's `expiry` bounds the whole exchange.

Wakes travel as follows:

- To W: the form of §2.1 to the same wallet, with `wake_text` in place of
  the offer text: iOS `link_prefix || "#" || wake_text` as a Universal
  Link only; Android the explicit intent of §2.1 with `wake_text` in the
  extra `zeconnect.extra.OFFER`.
- To A: the form of the return below, with `wake_text` in place of
  `ret_text`. W opens it before it has read the AppHello, so on iOS it
  takes `return_link` from message 0.

**A.** A claims `return_link` as W claims its link prefix in §2.1 (iOS:
`applinks:<host>` and an apple-app-site-association [^apple-universal-links] listing A's app id).
A sends `return_link`, in message 0 and the AppHello, only in a pairing
it started by §2.1 with a wallet whose registry entry takes this section,
and then shows no confirmation code. A accepts `ret_text` only through
that link, as the fragment `return_link || "#" || ret_text`, and confirms
the pairing when `ret` equals the value of its own session; any other
value A refuses, and shows that a return which is not this pairing's
arrived. Any app can open A's link, so a refused return says nothing of
the pairing in progress: A MUST NOT end that pairing because of one,
however many arrive, and keeps waiting for its own `ret`. That return
completes the pairing; without it, only the offer's `expiry`, the person,
or a wake of A's that could not be delivered (above) ends it. A wake
is never a return. A MUST NOT send a frame of the session, nor act on one
it opens, before it confirms.

**W.** After message 2, W shows `app_name` and the return target below and
asks the person to approve; nothing is stored and no request is accepted
before the approval, as for the code of §4.4. W refuses an AppHello whose
`return_link` differs from the one in message 0. On approval W returns
`ret_text`:

- iOS: W opens `return_link || "#" || ret_text` only as a Universal Link
  (`universalLinksOnly`) and shows `return_link`'s host as the host the app
  names for itself. iOS does not tell W which app or page opened its link,
  so W MUST NOT say that it was opened from that host (§8). When iOS opens
  no app, W discards the pairing.
- Android: W shows the label and package of the app that started it, from
  `Activity.getLaunchedFromPackage()` [^android-launched-from] on the intent that carried the offer,
  which is non-null only when A started W with
  `ActivityOptions.setShareIdentityEnabled(true)` [^android-share-identity],
  on Android 14 or later. A sets it. W returns
  `ret_text` in the extra `zeconnect.extra.RETURN` of an explicit intent
  with action `zeconnect.action.RETURN` to that package. When the
  launching package is null, W leaves `handoffReturn` clear, sends no wake,
  and both sides show the code of §4.4.

W MUST refuse every offer of §2.1 that arrives while another pairing of
this section is in progress, from the arrival of its offer until the
approval or the end of the pairing, and the one in progress with it, and
says that two apps tried to connect at once. A wake is not an offer, and
neither is the same offer text from the same launching package again before
W has read the first: that is the one offer handed over twice, and W keeps
one.

What this section does not give W: an app that hands W its own offer and
names A's `return_link` is approved under A's name. Its return then goes
to A, which refuses it. A MUST show the person that a wallet approved a
pairing this app did not ask for, also when A has no pairing in progress,
unless the return repeats the one that completed A's own pairing. W holds the
pairing until the person removes it, and each payment request is still
approved on W (§8).

## 3. Mailbox

A mailbox directory stores opaque frames under 16-byte ids.

- `PUT {relay}/m/{hex(id)}` with a body of exactly `FRAME` = 4096 bytes,
  answered 201. The directory MUST refuse any other length (400) and MUST
  refuse a PUT to an id that holds a frame (409). A client that receives
  409 GETs the id: the frame is stored when the id holds the bytes it sent
  (an earlier attempt landed) or nothing (already read and deleted); other
  bytes are another sender's, and the PUT has failed.
- `GET {relay}/m/{hex(id)}` returns the frame (200) and leaves it in place,
  or answers 404.
- `DELETE {relay}/m/{hex(id)}` removes the frame and answers 204, whether or
  not the id held one, so a repeated DELETE has the same effect and answer
  as the first.

Every frame on the wire is exactly 4096 bytes and is either AEAD output or
KEM ciphertext followed by AEAD output. A directory sees only ids that are
never reused and frames of one size.

**A frame is deleted only after its reader has it.** A reader sends DELETE
for a frame only once it holds the frame durably: the frame itself is
saved (for example in a persisted inbox), or the state the frame produced
is. Until then the frame stays at the directory, so an answer to GET that
is lost in transit, or a reader that stops before saving, costs nothing:
the next GET returns the same frame. A reader also deletes a frame it
discarded because it did not open (§5.2).

**A frame leaves only after its sender has saved.** A sender MUST save,
durably, the state a frame was sealed from — the session after the call
that sealed it — before the frame leaves the device, and MUST NOT PUT a
frame sealed from state it has not saved. A sender that stops before its
save restores the earlier state, and a frame sealed again from it takes the
same message key, nonce and id as the one that was lost: two plaintexts
under one ChaCha20-Poly1305 key and nonce, and a second PUT to an id
already used. Frames sealed from saved state that have not yet left are
kept with that state and sent after a restore.

The same holds for an older copy of the state from anywhere else. A device
backup, a copied device or a synced keychain that brings back a session as it
was before its last sealed frame makes the session reuse that frame's key,
nonce and id. A side MUST keep the session state out of backups and out of
storage that moves to another device, and MUST NOT run one session from two
copies. On iOS that is a Keychain item with a `ThisDeviceOnly` accessibility;
on Android, storage excluded from backup and device transfer. A person who
restores a device pairs again.

This holds for the frames of
a session. The state of a handshake MUST NOT be saved: a side that stops
before the pairing ends starts again with a new offer (§8), so no handshake
frame is sealed twice from one state.

**A reader may fetch a frame twice.** A reader that saved its state and
stopped before its DELETE, or whose DELETE failed, can fetch or be handed
the same frame again. The session MUST refuse the second copy without changing
state: a consumed frame's message key was deleted when it was first used
(§5.2), and the receive window has moved past its id, so the id is not
polled again. A frame never produces a second event. A reader keeps the
ids it has yet to delete with its saved state and retries them.

**Retention.** A directory MUST drop a frame that is not deleted within a
retention period R of its PUT; a GET does not extend it. R MUST be at
least RESEND (14 days, §5.3), since clients cannot learn R and resend an
unanswered rekey offer only after RESEND. R bounds how long a party can be
away and still receive every frame sent to it. A side that starts its
rekeys as §5.3 recommends offers one at most a day into an epoch; a peer
away for less than R still finds the RekeyOffer and every frame sent
before it. An
offer still outstanding after R is sent again (§5.3).
Handshake frames are needed only until the offer expires (at most 600 s by
W's clock, §2), but the directory treats them like session frames and holds them
as long. Clients MUST assume that a frame not fetched within R of its
PUT may be gone, and that a sender never learns whether or when a frame
was read. A payment request whose frame is lost stays pending at A, never
treated as paid or declined (§6.3); A recovers it with a
RequestStatusQuery (§6.4), to which W answers 6 for a request that never
arrived.

**Which layer guarantees what.** The directory guarantees only that a held
frame is not overwritten (409) and that a frame not deleted is gone after
R. It keeps no record of deleted or expired ids: once an id is empty, a
PUT stores a frame there again. Replay protection is the session's: an
honest sender never reuses an id (each id is derived from the epoch and
message counter, §5.2), and a frame stored again at a consumed id is never
polled and does not open. A directory that refused deleted ids would add
no protection the session lacks and would have to remember every id it
ever held.

Clients reach the directory only through its Oblivious HTTP gateway,
by way of a relay operated by a party other than the directory's (§3.1),
so that no single server sees both the client's IP address and its
mailbox ids. A directory serves no other HTTP route to the operations
above. Clients MUST NOT send a push notification per message, which would
show its sender and the push service when each message was sent. A wallet
therefore learns of a request only when it next reads the mailbox: an app
that sent one SHOULD tell the person to open the wallet, and shows the
request as waiting until it is answered.

Handshake ids are derived from the offer secret:

```
hs_prk = HKDF-Extract(salt = "zeconnect/v1/mailbox", ikm = psk)
id_hs(i) = HKDF-Expand(hs_prk, "hs" || u8(i), 16)        i = 0, 1, 2
```

### 3.1 Oblivious HTTP

The three operations of §3 travel as Oblivious HTTP (RFC 9458 [^rfc9458]).

**Suite.** HPKE (RFC 9180 [^rfc9180]) base mode with KEM X-Wing (0x647a,
draft-connolly-cfrg-xwing-kem-11 [^xwing]; Npk 1216, Nenc 1120), KDF HKDF-SHA256
(0x0001) and AEAD ChaCha20-Poly1305 (0x0003). The gateway's private key is
a 32-byte X-Wing seed. draft-ietf-hpke-pq-05 [^hpke-pq] requests 0x647a for
MLKEM768-X25519, whose key pair from a 32-byte seed is X-Wing's (its
Appendix A.5 `skRm` gives `pkRm` under X-Wing key generation); its
`DeriveKeyPair` from other input keying material is not used here.

**Gateway.** The directory's gateway is `{relay}/.well-known/ohttp-gateway`
(RFC 9540 §5 [^rfc9540]). GET returns its key configuration as
`application/ohttp-keys` (RFC 9458 §3.2); POST takes an encapsulated
request (`message/ohttp-req`) and answers 200 with `message/ohttp-res`.

**Keys.** A client fetches the key configuration before its first operation
and MAY keep it for the life of the session; one that does not store it
fetches it again after each start. It uses it only when
`H("zeconnect/v1/ohttp-keys" || body)` equals the offer's `keys_hash`, which binds every client of one offer to one
configuration (RFC 9540 §7.1). A's own copy of `keys_hash` comes from its
configuration, never from a relay's answer: a relay that chose it could name
its own key and read every mailbox id. A body with any encoding error is
refused whole (RFC 9458 §3.2); otherwise the client uses the first
configuration with KEM 0x647a that offers (0x0001, 0x0003). A client fetches
it with GET on the URL it POSTs requests to, and a relay MUST answer that
GET with the gateway's key configuration. The hash decides whether the body
is used, so the relay is not trusted with it. An answer with a status other
than 200 is a lost answer, not another configuration. A client MUST NOT fetch it
from the directory, also when the relay fails or answers another body: a
direct fetch shows the directory the client's address next to its first
request, which by timing links that address to mailbox ids without any
relay's records (§8).

A client sends its requests to no URL but its relay's. It MUST NOT follow a
redirect (3xx), which it treats as a lost answer (Errors, below): following
one to the directory would show the directory the client's address.

**Relay choice.** Each client chooses its relay. A client configured with a
relay of its own POSTs to `{base}/{relay}`, where `base` is that relay's URL
without a trailing `/` and `{relay}` the offer's directory origin as written,
for example `https://ohttp.example/https://mailbox.example`. A client with
none POSTs to `ohttp_relay`. That is the relay the app named in the offer:
a W with no relay of its own sends all its traffic there, the key
configuration fetch included, and whoever runs it learns W's IP address
and when W is active (§8).

- A client with its own relay MUST NOT fall back to `ohttp_relay` when its
  own fails; it retries, or tries another relay of its own. Otherwise a
  directory that refuses W's relay moves both sides onto one relay.
- W's relay SHOULD be run by neither the directory's operator nor the
  operator of the relay A uses. W cannot check who runs a relay; a wallet
  ships or lets the person set relays whose operators it knows.
- A directory open to every relay answers GET
  `{relay}/.well-known/ohttp-gateway?allowed_purposes` with 200, content type
  `application/x-ohttp-allowed-purposes` and the list of purposes it accepts:
  u16 number of entries, then each entry as u8 length and bytes. The list
  holds the 46-byte purpose
  `zeconnect 6b30e43e-cb0b-43c4-a904-02f6da7ea6f5`, so with no other entry the
  body is 49 bytes. This is the opt-in of BIP 77 [^bip-0077] as its relays
  read it: the first field counts entries, not bytes. The directory then
  MUST accept requests from any relay. A directory that admits only relays
  it knows answers 404, and only those relays reach it.

**Requests.** A client POSTs each operation to its relay as
`message/ohttp-req`; the relay forwards it to the gateway (RFC 9458 §5).
The encapsulated request is the binary HTTP message (RFC 9292 [^rfc9292],
known-length) for the operation of §3: method PUT, GET or DELETE, scheme
`https`, an empty authority, path `/m/` and 32 lowercase hex digits, no
header or trailer field, and content of the 4096-byte frame for a PUT and
none otherwise. The answer is the binary HTTP response: the status of §3,
no field, and the frame as content for a 200. Each message is padded with
zero bytes to `PLAIN` = 4160 bytes (RFC 9292 §3.8; the longest, a PUT, is
4148), so every encapsulated request is 5303 bytes (7 + 1120 + 4160 + 16)
and every encapsulated answer 4208 (32 + 4160 + 16), whatever the
operation and outcome. A receiver MUST refuse non-zero padding and any other
length.

**Errors.** A request the gateway cannot open (wrong length, unknown key
id or algorithms, failed decryption) is answered without protection: 400,
with the `ohttp-key` problem type (RFC 9458 §5.3) for an unknown key
id or algorithms, and 415 for another content type. A request that opens
but is not an operation above is answered sealed, with status 400 inside.
A client treats an answer that is not an encapsulated response like a
lost answer (§3: the operation may be retried) and refetches the key
configuration only for a new pairing.

**Retries.** RFC 9458 §6.5.1 forbids an automatic retry without a sign that
the request was not processed. This binding departs from it, because
repeating an operation of §3 is harmless. GET leaves the frame in place, and
a repeated DELETE changes nothing. A repeated PUT is answered 409 while the
frame is held; one that arrives after the reader's DELETE stores a second
copy, which the session refuses if it is read (§3) and which expires. Each
retry is encapsulated anew.

Vectors: RFC 9458 Appendix A (core `rfc9458_appendix_a`);
draft-ietf-hpke-pq-05 Appendix A.5, this suite (core `hpke_pq_appendix_a5`);
`core/tests/vectors/ohttp-python.json`, made by `diff/ohttp_ref.py`, an
implementation of this section from the RFCs; `diff/run.sh` checks Rust
requests and answers against it.

## 4. Handshake

Messages 1 and 2 follow the PQNoise pattern `pqNK` [^pqnoise], the KEM form
of Noise `NK`: W is the initiator, and A's per-pairing KEM key is the
responder static key, known to W through `commit`. It is not the published
pattern unchanged, so the published proof does not cover it; its evidence is
the symbolic model below. The main differences:

- The psk is mixed into the chaining key at initialisation (`MixKey(psk)`,
  with the offer that carries it already in `h`), not by Noise's `psk0`
  modifier [^noise].
- Message 0, which delivers `pkA` under a key from the psk, comes first.
- `pkE` is sealed inside `c1` (§4.2) and `ct2` inside `c2a` (§4.3).
- Nonces are big-endian (§1).
- The split gives the session root and the code key (§4.4), not two cipher
  states.
- The confirmation code (§4.4) is added.

`model/connect.pv` models the handshake as specified here.

State: chaining key `ck`, transcript hash `h`, current key `k`, nonce
counter `n`.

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

W decrypts, takes the first 1216 bytes as `pkA'` and the next 32 as `cA`,
keeps `cA` for message 2, and MUST abort unless the other 2832 bytes are
a `block` (§4.2) whose body is empty or a `link_prefix` of §2.1 of
11..=256 bytes,
`H("zeconnect/v1/commit" || pkA') == commit` and `pkA'` decodes as an
X-Wing public key (the ML-KEM part passes the FIPS 203 §7.2 [^fips203] modulus check).
Message 0 only carries the key and `link`; it is not mixed into the
transcript beyond `pkA`. An empty `link` encodes as 2832 zero bytes. W
keeps `link` for the wake of §2.2 and ignores it when it does not take
part in §2.2.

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

In these layouts `block(n, body)` is
`u16(len(body)) || body || zeros(n - 2 - len(body))`; `len(body) > n - 2`
MUST be refused, and on receipt any non-zero padding byte MUST be refused.

A: splits `frame1`, decapsulates `ct1` with `skA`, mixes as above, opens
`c1`, and MUST validate `pkE` as in §4.1. A then deletes `skA` and marks the
offer consumed.

### 4.3 Message 2, A → W, at `id_hs(2)`

A:

```
(ss2, ct2) = KEM.Encaps(pkE)
c2a = Seal(ct2)                             1120 + 16, nonce 1 under the key of c1
MixKey(ss2)
c2b = Seal(nA || block(2912, AppHello))     32 + 2912 + 16
frame2 = c2a || c2b                         1136 + 2960 = 4096
```

W opens `c2a`, decapsulates `ct2` with `skE`, `MixKey(ss2)`, opens `c2b`,
MUST abort unless `H("zeconnect/v1/sas-commit" || nA) == cA`, then deletes
`skE`.

### 4.4 Split

```
out  = HKDF(salt = ck, ikm = "", info = "zeconnect/v1/split", 64)
root = out[0:32]
code = out[32:64]        request code key (§6.2.1)
sas  = H("zeconnect/v1/sas" || pkA || pkE || nA || nW)
```

Every input of `sas` is fixed before A reveals `nA`: A committed to `nA`
in message 0, before W chose `pkE` and `nW`, and W sent those before it
learns `nA`. No side can choose its contribution knowing all of the
other's.

The session starts in epoch 0 from `root` (§5.1). Each side keeps `code`
for the life of the session; a rekey does not change it. Except in a pairing
of §2.2, both sides MUST show
a 6-digit confirmation code `u32(sas[0:4]) mod 1000000`, zero-padded, and ask
the person to confirm that the two match. A MUST NOT send a frame of the
session, nor act on one it opens, until the person confirms on A; W MUST NOT
act on a request until the person confirms on W. W reaches its code only by
accepting message 2, so a pairing W refused (an expired offer, §2) shows no
code on W and is not confirmed on A.

### 4.5 What the handshake guarantees

- W knows it talks to the holder of `skA`, the key committed in the offer it
  scanned: only that party can decapsulate `ct1`, so only it can produce
  `c2a`.
- A knows message 1 came from a holder of `psk`.
- The session key depends on `ss1`, to A's per-pairing key, and on `ss2`, to
  W's ephemeral key. Once `skA` and `skE` are deleted, no key left on either
  device opens the recorded handshake. What saved session state still opens
  is in §5.3.
- Confidentiality and authentication both reduce to X-Wing (hybrid) and the
  secrecy of the offer channel; no classical-only signature is used.
- The confirmation code is a substitution check. An attacker who sees the
  QR code before W scans it can pair with A in W's place; W then reaches no
  code, and the person, finding none on W, does not confirm on A. The code
  also catches an attacker who controls the offer channel actively,
  handing W an offer of its own while pairing with A in W's place, except
  with probability about 10⁻⁶ per pairing: toward W it committed to its
  nonce before W's `pkE` and `nW`, and toward A it sends `pkE` and `nW`
  before A reveals `nA`, so neither code can be steered to equal the
  other (§4.4).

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

The frame carries no header; the receiver knows `(e, n)` from the id it
polled. A receiver polls the next expected id of each live epoch. It MAY
derive and store message keys for up to `MAX_SKIP` = 64 ids ahead to accept
out-of-order frames, and then also polls the id of every stored key; a
frame more than 64 ahead is not fetched. A receive chain holds at most `MAX_SKIP` stored keys: when storing more, the oldest are
deleted, and a frame whose key was deleted MUST be refused. A frame
the directory lost (retention, or a restart of its store, §3) leaves its id
empty for good, so a receiver that polls only the next few ids stops
seeing frames once that many in a row are lost. A receiver therefore polls
the next `MAX_SKIP` + 1 ids of each live epoch on its first poll after it
starts and at least every 30 minutes after. A frame this side has to send
SHOULD NOT wait for that poll to finish; a poll stopped for one does not
count, and the next poll reads those ids again. Between those polls a
receiver reads the next id of each live epoch, and after a frame the one that
follows; the ids of stored keys need reading only about once a minute. Every
read costs 9511 bytes, and one client's 65-id polls every 30 minutes about
30 MB a day for each live epoch, so it SHOULD read often only while an answer is
likely (a pairing, or the minutes after a frame was sent or received or the
program came to the front) and less often otherwise. Each message
key and chain key is deleted once used. A frame that fails to open is
discarded and the expected counter does not advance. A frame whose AEAD
opens and whose block (§1) is well formed is consumed and deleted whatever its body: a body that is refused does
not bring the frame back. A Revoke that waits (§5.4) is the one exception. A type sent against its direction in §7, and a
RekeyAccept with no RekeyOffer outstanding, MUST be refused.

### 5.3 Rekey

Each side SHOULD start a rekey after sending 20 messages in the epoch or 1
day, whichever is first, and has at most one RekeyOffer outstanding. If
both sides have one outstanding, W ignores A's offer and A accepts W's (the
wallet wins the tie). A RekeyOffer or RekeyAccept that opens under the
previous epoch's keys is ignored, except as **Re-sent accept** provides.

**Re-sent offer.** An offer is outstanding from when it is sent until its
RekeyAccept arrives or the sender accepts the peer's offer. A side whose
offer has been outstanding for `RESEND` = 14 days (1 209 600 s, the
retention period R of §3) SHOULD send it again:
a new RekeyOffer frame, the next message of the current epoch, carrying the
same `pkR`; `skR` is kept and the 14 days count from the re-send. It MUST
NOT send a different key while an offer is outstanding. Without this, an
offer that expired unread at the directory stays outstanding for good, and
when it is W's, A's own offers lose the tie, so neither side rekeys again.

Every copy carries one key, so an accept of any copy gives the offerer the
root the accepter derived. The peer acts on the first copy it opens, by the
rules above; any later copy was sealed under the epoch the peer has since
left, so it opens under the previous epoch's keys and is ignored (or
answered, as **Re-sent accept** provides), or it no longer opens at all
once that epoch's receive chain is deleted. Crossing
offers, first copies or re-sent ones, are settled by the tie rule.

```
RekeyOffer  (type 0x30): pkR [1216]         sender generates (skR, pkR)
RekeyAccept (type 0x31): ctR [1120]         receiver: (ssR, ctR) = Encaps(pkR)
R' = HKDF(salt = R, ikm = ssR, info = "zeconnect/v1/rekey", 32)
```

The receiver validates `pkR` as `pkA'` in §4.1; an invalid one MUST be
refused, and the epoch does not change.

Both sides move to epoch e+1 with root `R'`. The accepter switches its
sending direction after sending RekeyAccept; the offerer switches after
receiving it. `skR` and `R` are deleted at the switch: each side derives
the epoch e+1 chains from `R'` and then overwrites `R` with `R'`, so a
state captured after the switch cannot rederive epoch e's chains or any
message key already used in it. Of epoch e a side keeps only its receive
chain and the keys stored for skipped ids (§5.2), until its next switch,
so every frame the peer sealed in epoch e before moving still opens in
whatever order it is fetched; the accepter also keeps the send chain, as
below, until the first valid frame of epoch e+1 arrives. The offerer deletes
epoch e's send chain at the
switch.

**Re-sent accept.** The accepter also keeps, until that first valid frame
of epoch e+1 arrives, the previous epoch's send chain, `ctR`, and
SHA-256(`pkR`) of the offer it accepted. Until then the offerer may not
have the accept: when a RekeyOffer opens under the previous epoch and its
`pkR` hashes to the kept value, the accepter sends a new RekeyAccept frame
carrying the same `ctR` as the next message of the previous epoch's send
chain, and stays in epoch e+1. Any other RekeyOffer that opens under the
previous epoch is ignored, as above. The offerer, still in epoch e with
`skR`, opens the copy as the next message of epoch e, decapsulates the same
`ssR`, derives the same `R'` and switches; a further copy or the original
opens under its previous epoch and is ignored, or no longer opens. The
first frame of epoch e+1 the accepter opens comes from an offerer that
switched, so the accepter then deletes the send chain, `ctR` and the hash;
the receive chain stays until its next switch.

An accept lost at the directory is thus recovered by the offerer's next
re-sent offer: within `RESEND` of the offer. An accept that expired unread
sat at the directory for R, and the offer is older than it, so with R of at
least 14 days (§3) the offerer's offer is due to be re-sent as soon as it
polls again. Frames of epoch e+1 the accepter sent meanwhile are read
once the offerer switches, if still held by the directory (§3).

The copy reveals nothing new: `ctR` was already sent, sealed, and the
offerer decapsulates it only while it holds `skR`. A copy is a new frame
under a new message key and id, so a replayed frame still opens at most
once. The kept send chain encrypts only copies, and the accepter's state
already holds `R'`.

### 5.4 Revocation

`Revoke` (type 0x20, empty body). Either side MAY send it. The sender
deletes the session immediately after sending; the receiver deletes it on
receipt. An accepter that still keeps a sent RekeyAccept (§5.3) seals the
Revoke as the next message of the previous epoch's send chain, not the
current one: the offerer may not have the accept and cannot open a frame of
epoch e+1, while the previous epoch opens for it whether it has switched
(its kept receive chain) or not (its current one).

A Revoke can open while frames sent before it are unread, a payment's result
among them: under the previous epoch, when they wait in the current one; or
under the current epoch with a key stored for an earlier id (§5.2), when the
poll that found it had read that id a moment too soon. A receiver that opens
one in either place MUST first read the current epoch's next `MAX_SKIP` + 1
ids and the ids of its stored keys, as its first poll does, again after each
read in which a frame other than the Revoke opened, and act on the results
and answers they hold; then it deletes the session. Until then the Revoke
counts as unread: its key is kept and no state changes, so a receiver that
stops in between finds it again. It sends nothing more, so a RekeyOffer or a query found
there has no answer, and W drops a request found there unshown. When the
accept itself was lost at the directory, the offerer cannot derive the epoch it began, and what
was sent in it is lost with it: the Revoke then opens under the offerer's
current epoch, and requests without a result stay undecided (§6.3).

A session does not end with a payment open on the screen:

- Before W sends Revoke, or erases the session with the wallet or the
  account it belongs to, it MUST answer every request without a result: 1 or
  2 where signing has not begun, 3 where it is in doubt. It SHOULD poll once
  before that, so a request still at the mailbox is answered too: A gets no
  answer for one W never read. When the person ends the session, that poll
  MUST end within a number of reads A cannot raise, and it does not read
  behind a Revoke of A's: A could otherwise hold the session open by sending.
- Once W has sent or received a Revoke it MUST take every request of the
  session for which signing has not begun off its screen, and MUST NOT begin
  to sign it.
- A that sends Revoke with a request pending gives up its answer (§6.4). It
  SHOULD withdraw the request (§6.7) and wait for the answer first, and MUST
  tell the person when it does not.

A revoked or deleted
session MUST NOT be reused; pairing again
requires a new offer.

## 6. Bodies

Encoding is strict and deterministic: fields in the order listed, no
optional fields other than those whose presence a capability bit decides
(§6.1 `max_payments`, §6.7), `str16` = `u16 length || UTF-8` (limits count bytes), lists = `u16 count ||
items`. Trailing bytes, invalid UTF-8 and unknown types MUST be refused.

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

A MUST NOT send `return_link` to a W whose WalletHello lacks bit 5. A W
without bit 5 refuses an AppHello with bytes after `max_zat`; a W with it
accepts nothing after `max_zat` (no §2.2 return) or exactly one
`return_link` that is a `link_prefix` and equals message 0's `link`
(§4.1), and refuses anything else.

The access extension is a separate document of the reference implementation
[^zeconnect]. An implementation of this document alone treats bits 6 and 7 as
unknown and refuses a WalletHello that sets one, and refuses a `max_zat` of 0
and types 0x40..=0x4F.

**Network.** A receiver MUST refuse any other `network` value. Each network
has its own address encodings (zcash_address 0.15.1 `src/constants.rs` [^zcash_address],
modules `mainnet`, `testnet`, `regtest`):

| | main | test | regtest |
|---|---|---|---|
| Sapling HRP (Bech32) | `zs` | `ztestsapling` | `zregtestsapling` |
| Unified Address HRP (Bech32m), revision 0 | `u` | `utest` | `uregtest` |
| Unified Address HRP, revision 2, shielded-only | `zu` | `zutest` | `zuregtest` |
| Unified Address HRP, revision 2, transparent-including | `tu` | `tutest` | `turegtest` |
| TEX HRP (Bech32m) | `tex` | `textest` | `texregtest` |
| P2PKH, P2SH prefixes (Base58Check) | `0x1CB8`, `0x1CBD` | `0x1D25`, `0x1CBA` | `0x1D25`, `0x1CBA` |

A Unified Address of either revision is decoded as ZIP 316 [^zip-0316] defines it:
items in ascending typecode order without duplicates, receivers of their
fixed lengths, no P2PKH with P2SH, typecodes and lengths as canonical
compactSize, and the 16-byte padding naming the HRP. An all-uppercase string
is its lowercase form, and mixed case MUST be refused. A revision 0 address
MUST hold a Sapling or Orchard receiver. Typecode `0x04` (ZIP 273 [^zip-0273],
a draft) is a transparent receiver of 33 bytes; an address that holds it
beside a P2PKH, P2SH or Sapling receiver MUST be refused.
Metadata items (typecodes `0xC0..=0xFC`) are not receivers. A revision 0
address holding a metadata item of typecode `0xE0` or above MUST be refused;
a revision 2 address MUST be refused for an unrecognised one of `0xE2` and
above, for an expiry height (`0xE0`) not of 4 bytes or an expiry time
(`0xE1`) not of 8, and, under a `zu` HRP, for a transparent receiver.
Expiry values are not evaluated here; the wallet, which builds the
transaction, applies ZIP 316's expiry rules. Nor is a receiver checked to be
a valid curve point or key: the wallet's own decoder does that, and a wallet
that cannot pay a receiver refuses the request (§6.2 rule 9). The address is
decoded in full before its network is compared, so a malformed address is
refused as not shielded on any network.

Regtest shares testnet's Base58Check prefixes, so a transparent address
does not say which of the two it is for; it is refused by §6.2 rule 1 on
either. The §6.2 rules apply on regtest exactly as on testnet, each
address checked against the encodings of the WalletHello's network.

Regtest is a local development chain with no value. An app SHOULD refuse
a WalletHello with `network` 2 in a release build, before showing the
confirmation code; the protocol does not enforce it. A receiver that
predates value 2 refuses such a WalletHello as malformed, so a regtest
wallet pairs only with an app that knows the value; WalletHellos for
main and test are encoded as before.

A wallet whose signer limits one transaction, for example an offline
signer that takes a bounded number of outputs or a bounded request size,
sets `maxPayments` and the largest count it can sign in one transaction.
Bit 3 MUST NOT be set without bit 0: a wallet without `multiRecipient`
takes one payment per request already. A receiver MUST refuse a WalletHello
with bit 3 set and the field missing, a `max_payments` below 2, bit 3
without bit 0, or bytes after `caps` when bit 3 is clear. A WalletHello
without bit 3 is encoded as it was before the bit existed. Without bit 3
there is no declared limit beyond the protocol's own: rule 4, the
3800-byte URI (§6.2) and `max_zat`.

### 6.2 Payment request (A → W, type 0x10)

```
request_id [16]  random
uri        str16  a ZIP 321 URI, at most 3800 bytes
expires    u64    present exactly when W set `lifecycle`: unix seconds, above 0 (§6.7)
```

The URI carries one or more payments (ZIP 321 [^zip-0321] `address.N`, `amount.N`,
`memo.N`, `label.N`). It MUST match ZIP 321's grammar and semantics, and
in addition: every parameter of the query is non-empty and has `=`
(`zcash:addr?`, `&&`, a trailing `&` and a bare `x` MUST be refused), and
every value percent-decodes to UTF-8, known parameter or not. A `%` that
does not begin two hex digits makes the URI invalid (ZIP 321: percent
escapes only as RFC 3986 `pct-encoded` [^rfc3986]).

Rules for the sender, re-checked by the receiver before it shows anything:

1. **Orchard only.** Every recipient address MUST be a Unified Address whose
   receivers include an Orchard (typecode `0x03`) receiver. Transparent
   addresses, TEX addresses (ZIP 320 [^zip-0320]), Sapling addresses,
   Unified Addresses whose only shielded receiver is Sapling (`0x02`), and
   Unified Addresses with no shielded receiver MUST be refused: from NU8
   activation no wallet may create a transaction with a Sapling output and
   an input from outside the Sapling pool (ZIP 219 [^zip-0219]), so a payer
   holding Orchard or Ironwood funds cannot pay one. The decision is made by
   decoding the address and reading receiver typecodes, never by its string
   prefix. The rule is the same on every network. The URI carries the address
   in lowercase, with the revision and prefix it was given in and nothing
   beside it; the text before the URI's query MUST be ASCII letters and
   digits only.
2. **Network.** Every address MUST be for the network in WalletHello.
3. **Amounts.** Every payment MUST carry an amount of at least 1 zatoshi;
   amounts are integer zatoshi and their sum MUST NOT exceed `max_zat` or
   21 000 000 × 10⁸.
4. **Multiple payments** are sent only to a wallet whose WalletHello set
   `multiRecipient`. A wallet that set it MUST pay every payment of the
   request in one transaction or refuse the whole request.
5. Payment requests are only sent inside the session. An app MUST NOT hand
   a request with more than one payment to a wallet as a plain `zcash:` URI
   or QR code.
6. **Memos.** Nothing depends on a memo arriving; payments are matched by
   txid and amount. A payment's `memo` MUST be text the wallet can show: the
   UTF-8 text form of ZIP 302 [^zip-0302], held to the characters of rule 8
   with U+000A (line feed) also allowed, and not blank as rule 8 defines it, a
   line feed counting as blank. A memo of any other form, or one that
   breaks this, or whose base64url text has unused bits that are not zero,
   MUST be refused with the whole request. The ZIP 302 "no memo" encoding and
   an empty text are no memo, and an empty `message` is no message.
7. **Orchard receivers need `nu63`.** A request MUST NOT include a payee
   whose address has an Orchard receiver (typecode `0x03`) unless the
   wallet's WalletHello set `nu63`. Every address rule 1 accepts has one, so
   a wallet that did not set `nu63` is sent no payment request. A wallet
   that set `nu63` MUST pay an Orchard receiver into the Ironwood pool and
   MUST NOT pay any external receiver in the Orchard pool after NU6.3
   activation (ZIP 326 [^zip-0326]). For a Unified Address with both
   Orchard and Sapling receivers it MUST pay the Orchard receiver and MUST
   NOT pay the Sapling one (rule 1). Decided by receiver typecode, as in
   rule 1; each payee is checked in paramindex order, rules 1 and 2 before
   the others.
8. **Labels and shown text.** A payment MAY carry a ZIP 321 `label`: who is
   paid, for the wallet's approval screen. Decoded, it MUST be 1..=96 bytes
   of UTF-8, MUST NOT be blank and MUST NOT contain a barred character.
   Barred are the characters that break, reorder or hide text on screen:
   - a control character (Unicode general category Cc: U+0000..=U+001F,
     U+007F..=U+009F), a line or paragraph separator (U+2028, U+2029);
   - a bidirectional embedding, override or isolate (U+202A..=U+202E,
     U+2066..=U+2069);
   - an invisible character: U+00AD, U+034F, U+115F, U+1160, U+17B4, U+17B5,
     U+180E, U+200B, U+2060..=U+2065, U+206A..=U+206F, U+3164, U+FEFF,
     U+FFA0, U+FFF0..=U+FFFB, U+1BCA0..=U+1BCA3, U+1D173..=U+1D17A,
     U+E0000..=U+E00FF, U+E01F0..=U+E0FFF;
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

   The barred characters and the variation selectors are together every
   character of the property Default_Ignorable_Code_Point of Unicode 17.0
   [^ucd-derived] but U+061C and U+200C..=U+200F, with Cc, U+2028, U+2029 and
   U+FFF9..=U+FFFB added. Those five are allowed anywhere: right-to-left text,
   Persian and Indic scripts and emoji sequences use them. Variation selectors
   are allowed on their bases because emoji (U+FE0F), Mongolian and the
   ideographs of Japanese names use them.

   A ZIP 321 `message` that is not empty MUST NOT be blank and MUST NOT
   contain a barred character, with no length rule beyond the URI's. The same
   holds for the offer's `app_name` (§2) and for the `wallet_name` and
   `app_name` of the hellos (§6.1). The `reason` of a payment or swap result
   (§6.3, SWAP §2) MUST NOT contain a barred character either, but may be
   blank: refusing it would lose the result, and the app shows no reason. An
   offer or message carrying a string that breaks this MUST be refused, a
   request with one label that does MUST be refused whole. These rules are
   applied to what arrives and what is sent, not to the names of a session
   already saved. Percent-decoding is RFC 3986's: `+` is a literal plus sign.
   A label is the app's claim, not authenticated against the address; a
   wallet shows it beside the address, never in its place.
9. **Exact outputs.** A wallet that accepts a request MUST pay exactly its
   payments in one transaction: each address the amount the request gives
   it, paid to the Orchard receiver of its Unified Address in the Ironwood
   pool and never to its Sapling or transparent receiver, as one output per
   payment, with no payment merged with another,
   split, re-routed or changed in amount, and no output added other than
   change to the wallet's own account and the zero-value outputs that pad a
   shielded bundle, which pay nobody. Beyond that it spends only the fee. A
   wallet that cannot
   build that transaction — a fee rule, a missing pool, too many outputs —
   MUST refuse the whole request (§6.3 status 2) and builds nothing else in its
   place.
10. **Payment limit.** A request MUST NOT carry more payments than a
   WalletHello's `max_payments`, when it is present. When A has more
   payments to make than that, it splits them into several requests, each
   within the limit; how A groups the payees is A's choice. Each request is
   paid by its own transaction, so the rule 4 single-transaction guarantee
   covers each request, not the whole set: A tracks every request
   separately and treats the set as paid only when each is.
11. **Duplicate rule.** A request id is used once in a session. W keeps one
   record of the last 1024 request ids it received (0x10 and 0x16),
   answered 6 for (§6.4) or saw withdrawn before they arrived (§6.7), and
   which of them it never received, and MUST refuse a request whose id is in it or
   is pending (rule 12); the refused request is never shown. An id that has
   left the record and is not pending is not refused by this rule; A draws
   request ids at random (16 bytes), so only a sender repeating an id
   reaches it. The record is not a record of payments: A can push an id out
   of it, by withdrawing 1024 ids it never sent (§6.7) for example, and the
   id is then taken as a new request. A host MUST NOT decide from this record
   whether a request was already paid: it keeps its own record of what it
   signed for that.
12. **Pending limit.** At most 1024 requests (0x10 and 0x16 together) are
   pending — sent or received without a result. A MUST refuse to send a
   request while 1024 of its own are pending, and W MUST refuse a request
   received while 1024 are pending; the refused request is never shown.
13. **Shown before approval.** The wallet's approval screen MUST show, for
   every payment, the amount, the address (shortened only where the whole
   address can be opened from the same screen), the label as A's name for the
   payee, and the whole memo and ZIP 321 `message`; and for the request, the
   total, the fee, and `app_name` as a name the app gave itself. A wallet that
   sends the payee a memo MUST have shown that memo. A wallet that cannot show
   a part of the request MUST refuse the whole request (status 2).

A plain single-payee `zcash:` URI (rule 5) goes to a wallet that declared
no capabilities, so rule 7 does not apply to it; ZIP 326 binds that wallet
directly. Rules 1, 2 and 7 apply to one address on its own, so an app can
test an address where it is entered, before any request is built.

#### 6.2.1 Request code

Both sides MAY show a short code for a payment request, so the person can
see that the wallet's approval screen shows the request the app sent:

```
v    = u24(HKDF(salt = code, ikm = request_id, info = "zeconnect/v1/request-code", 3)) >> 4
sym  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"         Crockford base32: no I, L, O or U
rc   = sym[v >> 15 & 31] || sym[v >> 10 & 31] || sym[v >> 5 & 31] || sym[v & 31]
```

`code` is the request code key of §4.4. The result is four symbols, 20
bits: 32⁴ = 1 048 576 codes. A shows `rc` beside the request it sent; W
shows it on its approval screen for the request it received.

What a match shows: the request on W's screen has the `request_id` of the
request on A's screen, and arrived over this session. A different request
gives the same code with probability 2⁻²⁰ (about 9.5 × 10⁻⁷); with k
requests open at once, the chance that two of them share a code is about
k(k-1)/2 × 2⁻²⁰, 1.1 × 10⁻⁴ for k = 16. `code` is known only to the two
ends of the session, so neither the directory nor the relay can compute
the code of a request; a request from another session paired with the
same wallet (another app) carries that session's code, which matches A's
with probability 2⁻²⁰.

What it does not show: the payees, amounts and labels. Those are
authenticated by the session itself (§5.2): a frame that opens came from
the peer unaltered. The code adds nothing against a peer device that is
itself compromised, and it is not a confirmation the protocol checks; the
person compares it.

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

A request that decrypts but fails the receiver's re-check of §6.2 is
dropped without a result and without a record: a RequestStatusQuery for
it is answered 6 (§6.4), which A reads as the request not received.

Status 3 may still land: the wallet may yet broadcast it, or may already
have. A MUST NOT record a status-3 request as paid and MUST NOT send it
again as though nothing were built; it is held until a person, or the
wallet's history, says which way it went (txid, when given, is what to look
for).

**A wallet in doubt reports 3.** A wallet MUST report status 2 only when it
knows no signed transaction for the request exists — it stopped before
signing, or it destroyed what it built before any of it was handed to a
network component. Any failure after signing (a broadcast that errored,
timed out, was cut off, or whose outcome the wallet cannot read) is status
3, never 2. Reporting 2 for a transaction that then lands lets A ask for
the same payment again and have it paid twice; this protocol has no remedy
for an overpayment.

**Doubt ends.** Every transaction W builds for a request MUST have an expiry
height, and before it begins to sign W records a height after which nothing
it signs for the request can be mined. A wallet that answered 3 without a
txid because it does not know whether it signed MUST settle it: once it has
scanned past that height it answers a RequestStatusQuery with the transaction
it found in its history (state 4), or with 2 when it scanned without a gap
and found none that pays the request.

A receiver MUST refuse a result whose status is not 0..=3, a status-0 result
whose txid is all zero or whose reason is not empty, and a status-1 or
status-2 result whose txid is not all zero.

A treats a request with no result as pending, never as paid or declined.
A result for an unknown `request_id`, or a second result for one request,
MUST be refused. A result that was lost, or that left A holding a status-3
request, is recovered with a RequestStatusQuery (§6.4).

**Transaction id byte order.** Every `txid` field in this protocol (§6.3,
§6.4, §6.5) carries the 32 bytes in the order a block explorer and a node's
RPC display them: the reverse of the order the transaction's digest is
computed in (the double SHA-256 of a v1-v4 transaction, the ZIP 244 [^zip-0244] digest
of a v5 one). Lower-case hex of the field is the id as an explorer shows
it. A wallet whose library keeps ids in digest order (librustzcash `TxId`
holds digest order and displays it reversed) MUST reverse them before
sending and after receiving. Vector: the v4 testnet transaction of
`core/tests/vectors/txid-order.json` (from zcash_primitives 0.26.4,
`src/transaction/tests/data.rs` [^zcash_primitives-data], testnet block 280003) has double-SHA-256
digest `3956b54c…bdf064` and is sent as the bytes of
`64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639`.

### 6.4 Request status (A → W type 0x12, W → A type 0x13)

A keyless app cannot read the wallet's history. A RequestStatusQuery asks
the wallet what its own record says became of a request A sent. It is
separate from the PaymentResult: it MAY be sent any number of times,
before or after a result was delivered or lost.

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

States 0..=3 mean what the §6.3 statuses of the same number mean, and the
§6.3 in-doubt rule binds them: **a wallet in doubt answers 3, never 1 or
2.** It answers 1 or 2 only when it knows no signed transaction for the
request exists. A wallet that cannot read its own record of the request
answers 3 with an all-zero txid.

State 6 is final. W answers 6 only for a request id this session never
received, or whose request it dropped under §6.3; having answered it, W records the id as seen (§6.2 duplicate
rule), so if the request arrives afterwards — it was still in the mailbox —
it MUST be refused and never shown. A wallet that received the request and has
since lost its record of it answers 3, not 6. W keeps its record of every request
it signed a transaction for as long as the session lives. A MAY therefore
treat 6 as it treats 2: the request will never be paid by this wallet.
This holds only for a request A sent in the session it asks over. A
request sent in an earlier session (before a revoke and a new pairing,
or to another wallet) is not one this session could have received, so a 6
for it says nothing about whether it was paid; A MUST NOT ask about it in
a later session or read any answer there as 1, 2 or 6.

Once a result or an answer named a txid for a request, a later 1, 2 or 6 for
it contradicts a transaction the wallet said it signed. A MUST NOT ask for
the payment again on it, and holds the request as status 3. A 5 (expired) is
not such a contradiction.

A keeps a record of the request ids it sent in the session, saved with the
session, and MUST refuse to send a RequestStatusQuery for any other id. The
record is bounded: the reference core keeps the last 1024 ids sent, and
also accepts any request still without a result. An id that has left the
record MUST be refused, never asked about: refusing loses one query, while
asking about an id from another session could have its answer misread as
1, 2 or 6.

A sends a query only to a wallet whose WalletHello set `queries`; a wallet
that did not set it MUST refuse one. Each side holds at most 16 open queries;
opening another forgets the oldest, whose answer is then refused. W answers
each query at most once, with the query's `request_id`. A MUST refuse an
answer whose `query_id` names no open query (unknown or already answered),
whose `request_id` differs from the query's, that answers a TxStatusQuery,
or that breaks the table above. W MUST refuse a second query with an open
`query_id`.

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
transaction will not land through this wallet; unread is no evidence. An
app that clears a pending send, or withdraws a payment record, on an
unread answer lets the transaction go out while the payment is asked for
again — paid twice, with no remedy. **A wallet in doubt answers 4**: when
its history is not fully scanned, or a read fails, for any txid it cannot
place.

W uses one account for a session, chosen when it pairs: requests are paid
from it and queries answered from it. W states mined, here and in §6.4, only
at the depth it treats as confirmed itself.

`received_zat` is the transaction's balance change to the account the
wallet uses for this session, when that change is above zero, and 0
otherwise (a transaction that spent from the account is its own, and
brought nothing). With `state` and `height` it is what a payee app needs to
decide that money arrived: received means mined, not expired, and
`received_zat` above zero. It is in the same answer rather than a separate
query because every input to that decision is in it, read in one pass of
the same history, so the parts cannot disagree. `received_zat` is at most
21 000 000 × 10⁸. The wallet reads all of this from its own scanned state;
it MUST NOT look a queried txid up on a server.

Bound: a session body holds 4096 − 16 (tag) − 2 (block length) − 1 (type)
= 4077 bytes. An entry is 32 + 1 + 4 + 8 = 45 bytes, so an answer of n
entries is 16 + 2 + 45n bytes: 90 entries are 4068 bytes and fit, 91 are
4113 and do not. A query of 90 is 16 + 2 + 32 × 90 = 2898 bytes. A asks
about more transactions with more queries.

`queries` gates this message as it gates §6.4, with the same open-query
limit and matching rule. A MUST refuse an answer whose `query_id` names no open
query, whose txids are not the query's in the query's order, that answers a
RequestStatusQuery, or that breaks the table above; a receiver MUST refuse a
count of 0 or above 90, a duplicate or all-zero txid, and an unknown state.

### 6.6 Swap payment (A → W type 0x16, W → A type 0x17)

Types 0x16 and 0x17, and the WalletHello capability `swaps` that gates
them, are specified by the optional swap extension
[^draft-keerthi-chandan-zeconnect-swaps]. A wallet that does
not implement it leaves `swaps` unset and MUST refuse type 0x16 (§7).

### 6.7 Request lifecycle (types 0x18 and 0x19)

A request waits at the mailbox and on the wallet until the person answers
it. By then its amount may be out of date, or the debt settled another way.
A wallet that set `lifecycle` confirms the pairing to the app, takes an end
time with each request and a withdrawal of one already sent, and answers a
status query about a request still waiting. A WalletHello that sets
`lifecycle` MUST also set `queries`; a receiver MUST refuse one that does
not.

```
RequestWithdraw (0x18, A → W):  request_id [16]  a request A sent, without a result
PairingConfirmed (0x19, W → A): empty body
```

With `lifecycle` set, these bodies end with further fields, in this order;
without it they carry none of them:

| Body | Fields added at the end |
|---|---|
| PaymentRequest (0x10) | `expires` u64 |
| SwapPaymentRequest (0x16) | `expires` u64, `owed` str16 (SWAP §2) |
| SwapPaymentResult (0x17) | `quoted` str16 (SWAP §2) |
| RequestStatusAnswer (0x13) | `provider`, `deposit_address`, `deposit_memo`, `reference`, `quoted`, each str16 (SWAP §2) |

**Pairing confirmed.** W MUST send PairingConfirmed once the person confirms
the pairing on W, in a pairing of §2.2 too, before any other frame of the
session. It reads no frame of the session until then, so a RekeyOffer that
waits is accepted after it; a W that declines sends Revoke and no
PairingConfirmed. The codes are confirmed on each side separately, so A's own confirmation says nothing about
W's. To a W that set `lifecycle`, A MUST NOT send
a payment request of either kind until it has opened a frame from W in this
session or taken W's return (§2.2); until then it shows that the wallet has
not confirmed. Any frame of W's confirms the pairing, so A ignores a
PairingConfirmed that opens after another frame. A MUST
refuse a PairingConfirmed from a W that did not set `lifecycle`.

**Expiry.** A SHOULD set `expires` no later than the amount stays right, and
at most 14 days (R, §3) ahead. A request whose `expires` is 0 is dropped as
one that breaks §6.2 is (§6.3). A request is expired when W's clock reads more than `expires`. W MUST
NOT offer an expired request for approval or begin to sign it, and answers it
with status 2. Expiry changes nothing once signing has begun: W then answers
as it would have (§6.3), under the in-doubt rule.

**Withdrawal.** A MAY send RequestWithdraw for a request that has no result
yet; it MAY send it again. W acts on it by what it has done with the request:

- Pending, and signing not begun: W MUST take it off its approval screen,
  MUST NOT sign it afterwards, and answers it with status 2, or 1 when the
  person had already declined it.
- Signing begun, or a transaction signed: the withdrawal changes nothing. W
  answers the request as it would have (§6.3), under the in-doubt rule.
- Answered already: ignored.
- Never received in this session, or dropped by the re-check (§6.3): W records the id as seen (§6.2 rule 11),
  so the request is refused if it arrives later, and sends no answer. A
  RequestStatusQuery (§6.4) is answered 6.

W MUST refuse a RequestWithdraw when it did not set `lifecycle`.

**Waiting.** To a RequestStatusQuery about a request that is pending and for
which signing has not begun, W answers state 7, waiting: the txid is all
zero, the height 0 and every added field empty. A request that expired or was
withdrawn before signing began is no longer waiting: W answers as its result
will say, also before that is sent. Such an answer takes nothing off the
pending count (§6.2 rule 12): the request is pending until its result, which A
accepts as any other. State 7 says only what was so when W sealed it: A ignores
one for a request it holds a result or a txid for. State 7 MUST be refused from
a W that did not set `lifecycle`; such a W has no answer for this case and
sends none until the request is decided.

**None of these ends a request by itself.** `expires` is judged by W's clock,
and a withdrawal can cross the person's approval. A MUST NOT record a request
as unpaid, or ask for the payment again, because its `expires` passed or it
sent a withdrawal: the request stays pending until a result of status 1 or 2,
or an answer of 1, 2, 5 or 6 (§6.4), says so. A withdrawn request that comes
back with status 0 was paid.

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

**Capabilities, not versions, gate message types.** The version byte (§2)
fixes the offer, the handshake and the frame format; message types inside
a session are added under a WalletHello capability, as `multiRecipient`
gates a request with several payments and `nu63` gates every payment request;
`maxPayments` adds a WalletHello field and limits requests (§6.2 rule 10).
`lifecycle` adds fields to four bodies and gates 0x18 and 0x19 (§6.7).
A sends 0x16 only to a wallet that set `swaps`. A sends 0x12 and 0x14 only to a
wallet that set `queries`, so a wallet
that predates them never receives a type it cannot parse; a wallet that
did not set `queries` MUST refuse them. A receiver MUST refuse a WalletHello with
an unknown capability bit (§6.1), so a wallet that sets `queries` pairs
only with an app that knows the bit. This version is a draft that no
released wallet or app uses; once one does, a new bit is added only with a
version byte that tells the old app to expect it. A shielded pool that
follows Ironwood is added the same way: §6.2 names the receivers and the pool
this version pays.

## 8. Privacy and Security Considerations

The limits of what §1–§7 protect:

- X25519 points and ML-KEM ciphertexts in `ct1` are not encoded to be
  indistinguishable from random; a directory can tell a message-1 frame
  from other frames.
- The writer PUTs a frame and the reader GETs it under one id, so the
  directory links the two requests to each other, and learns that some
  writer and some reader share a session. It cannot tell who either is
  (it sees no client address), nor link that id to another of the session
  by the ids alone.
- GETs a poll sends together can be linked by their timing. The poll a
  receiver makes when it starts, and at least every 30 minutes, names the
  next 65 ids of each live epoch (§5.2). A directory that groups those
  requests can link up to 65 coming frames of that direction to each other,
  until ids beyond them are used. It learns that they belong to one session,
  not whose. The ids of the other direction are asked for by the other side.
  The poll is what finds frames after a gap; spreading it out would leave a
  wallet that is open for seconds at a time never finishing it.
- Letting frames expire in place of DELETE would not hide which reader took
  a frame: the GET names the id already. It would hide only when a frame was
  saved, at the cost of the directory holding every frame for R.
- Timing of PUT, GET and DELETE is visible to the directory. A DELETE
  follows the reader's GET of the same id once the frame is saved, so the
  directory learns that the caller of that GET kept the frame and how long
  saving took; through the Oblivious HTTP relay it still learns no client
  address. A frame stays at the directory between GET and DELETE, and up
  to R (§3) when the DELETE never comes.
- The relay sees each client's address, the time of each request and
  that it is for this directory; every mailbox operation and its answer has
  one size.
  A browser sends an `Origin` header naming the page's site with every
  cross-origin request: the relay sees the client address and the site
  together. The relay forwards none of the page's
  headers to the gateway.
  Requests from two addresses can still be linked by timing alone: one
  side's PUT and the other's GET of the same frame follow each other. A
  relay that carries both sides can do this by itself, and one that carries
  little other traffic offers few other requests to hide them among; two
  relays that carry one side each must pool their records. Which addresses
  each set of operators links, given perfect timing (`model/relay.pv`):

    | Records of | Links |
    |---|---|
    | one relay carrying one side, or the directory | no address |
    | one relay carrying one side, and the directory | that side's address and its mailbox ids |
    | both relays, or one relay carrying both sides | the two addresses |
    | both relays, or one relay carrying both sides, and the directory | both addresses and their mailbox ids |
    | the directory, had both sides fetched the keys from it directly | both addresses and their mailbox ids |

    A client that can reach an anonymity network such as
    Tor SHOULD send all its Oblivious HTTP requests, the key configuration
    fetch included, over it; the relay then sees the network's exit, not
    the client.
    Without one, the timing link stands while the relay has few users, and
    no polling schedule removes it: a client that polls only while it is
    open shows when it was opened, and a wallet is opened to answer a
    request. Polling at a constant rate would hide only the moments within
    that time. The two addresses are those of an app and the wallet paired
    with it; no payee address, amount or txid is among what the relay or the
    directory sees.
    The gateway's key configuration has no forward secrecy (RFC 9458
    §6.6 [^rfc9458]): a gateway key that leaks lets its holder, with the relay's
    records, link addresses to mailbox ids. Frames stay sealed by the
    session. The directory sees which relay carried a request, so a relay
    with few users narrows whose it is.
- A W with no relay of its own sends its traffic to the relay the app named
  in the offer (§3.1). Whoever runs that relay, which may be the app's own
  operator, learns W's IP address and when W is active, from the first
  request of the handshake, before the person has confirmed, for as long as
  the session lasts. Only a relay that W chose keeps its address from the
  app's operator.
- The key configuration is fetched through the relay (§3.1). A direct fetch
  would show the directory the client's address shortly before its first
  oblivious request, and the timing would link that address to a mailbox id.
  The relay can tell this fetch from the mailbox operations, so it learns
  when a client begins to use a directory: at a pairing, and at each start of
  a client that does not store the configuration.
- The offer channel (camera, OS intent, Universal Link) is trusted for
  pairing. The confirmation code exposes an offer seen by someone else
  first, and an offer replaced by someone who also pairs with A in W's
  place except one time in 10⁶ (§4.5); it depends on the person
  comparing the two codes. On Android the application id is not authenticated: an app
  installed under the wallet's id, where the wallet is not installed,
  receives the offer (§2.1). A that wants more checks the receiving
  package's signing certificate before starting the intent.
- A pairing in progress has no saved form (§3): `skA`, `skE` and the
  offer secret stay in memory until they are deleted, and a restored
  copy could accept a second message 1 for one offer, which §2 forbids.
  An app or web page stopped before the pairing ends starts again with a
  new offer, and the wallet drops the old one when it expires by its own
  clock, at most 600 s after it was made (§2). A paired session is saved and survives.
- `app_name` is not authenticated: any program can call itself by another's
  name in its offer and its AppHello. The confirmation code shows that W is
  paired with the program that showed the offer, not who made it. W shows the
  name as the app's own claim (§6.2 rule 13), and the person's approval of
  each payment is what limits a false one.
- An app that sends W the intent of §2.1 learns W's WalletHello once W
  starts the handshake, before the person confirms.
- A pairing of §2.2 compares no code. A confirms only a session W approved
  (`model/handoff.pv`): its offer reaches only W, and `ret` is bound to
  the session's `sas`. W has no such assurance: an app that hands W an
  offer of its own while naming A's `return_link` is approved under A's
  name, and W learns nothing of A's refusal. W's refusal of concurrent
  offers (§2.2) covers the case where that app races A; one that sends
  its offer when A has sent none shows the person an approval nobody
  asked for. On Android W names the app that started it, from the
  operating system. On iOS the host W shows is the app's own claim, and
  nothing vouches for it: the link that hands W an offer works from a web
  page or a message too, so an offer that names A's `return_link` can be
  started without A, and the wakes then bring A itself to the front. W's
  screen therefore MUST NOT say that the app was opened from that host.
- The wakes of §2.2 are not authenticated. An app that opens either
  side's link or intent makes it read the mailbox early or for nothing,
  and can bring it to the foreground; it learns nothing and changes no
  state, since every step is carried by a handshake frame. The link W
  wakes is the one A named in message 0, under the offer's key, so an
  app that does not hold the offer cannot redirect it
  (`model/handoff.pv`).
- X-Wing is an Independent Submission draft, not an IETF standard. Its
  security proof is published [^xwing-proof].
- The current epoch has no forward secrecy: a device keeps its root until the
  next rekey completes, so saved state taken from a device opens the recorded
  frames of that epoch. An epoch lasts until both sides have been online for
  a rekey, which is due after 20 messages or a day (§5.3).
- The offer fixes one key configuration for the whole session (§3.1). A
  directory that stops accepting that key, after a leak or by plan, ends
  every session paired under it, and those pair again. So does one that
  shuts down or changes its address.
- A paired app can send up to 1024 requests that wait for an answer (§6.2
  rule 12). None is paid without the person's approval, and the person can
  end the session.
- Any app on the device can end a pairing of §2.2 by sending W a second
  offer. It gains nothing else; the person pairs again.
- A status answer (§6.4, §6.5) is the wallet's word about its own history,
  not a proof: the session authenticates who said it, not that it is true
  of the chain. A query tells the wallet which transactions A cares about;
  the wallet is A's peer and already built or received them.
- A RekeyAccept that expires unread at the directory is recovered only
  when the offerer's offer is next sent (§5.3): up to `RESEND` after the
  offer. Until then nothing the accepter sends in the new epoch reaches the
  offerer, and frames of it older than R at the directory are lost.
- The request code (§6.2.1) is 20 bits, compared by a person.
- A wallet that sets `swaps` pays transparent deposits to a third-party
  provider; SWAP §3 states what that discloses.
- A TxStatusAnswer carries no memos. A payee app that needs a memo to tie a
  transaction to what it pays for cannot read one over this session.
- A TxStatusQuery MAY name any txid (§6.5): a paired app learns, 90 txids
  per query, which are in the wallet's history and what each brought to
  the session's account. Pairing grants this; a payee app needs it for
  transactions other people sent. Transaction ids are public, so an app that
  asks about all of them learns the receipts of that account, though no
  other account, no memo and no sender. A wallet that wants less disclosure
  answers 4 (unread) beyond a limit it sets, and can tell the person at
  pairing what the app can learn.
- The core accepts a RequestStatusQuery for any request id (§6.4). A
  wallet answers from what this session received: one that answers from a
  record shared across sessions tells a second app about a request the
  first app sent, given its 128-bit id.
- A request not yet answered can be approved for as long as W holds it. With
  a W that set `lifecycle`, its `expires` ends that and A can take it back
  (§6.7); with one that did not, only Revoke does.
- PUTs carry no credential and no proof of work (§3). The reference
  directory holds at most `--max-frames` frames (100 000 by default) and
  answers 503 when full, so clients that fill it (about 530 MB of requests
  at the default) block every new frame until older ones pass R; frames
  already held are still read. The relay sees requests only as encapsulations of one
  size, so a rate it sets is per client address and over every operation:
  the reference front's (`tls-front/`) `--upload-rate` holds an address to a byte rate,
  which bounds one address and not many. The reference directory and relay serve at most
  1024 connections at once; a request head must arrive within 10 s in at
  most 16 KiB and 32 fields, a body within 10 s and at most one
  encapsulated request plus one byte, and a connection closes 120 s after
  it opens (`mailbox/src/http.rs`).


# Rationale

- **Hybrid key agreement.** X-Wing is secure if SHA3 is secure and either
  X25519 or ML-KEM-768 is (X-Wing §6 [^xwing]): ML-KEM-768 against a future quantum
  adversary that records traffic today, X25519 against a flaw in the newer
  scheme.
- **One offer, no account.** The offer carries a fresh pre-shared key and
  a commitment to A's KEM key (§2). Nothing is registered anywhere, and
  the directory sees only random-looking ids.
- **Committed confirmation code.** Every input to `sas` is fixed before A
  reveals `nA` (§4.4). An active attacker in the offer channel cannot
  choose a key after seeing the other side's, so the two codes it would
  have to match agree only by chance.
- **Fixed frames and a blind directory.** Every frame is 4096 bytes, and
  ids derive from secrets (§3, §5.2): no two ids of a session are linked
  by their values, and no size tells one message type from another. The
  Oblivious HTTP relay (§3.1) keeps client addresses from the directory;
  what timing still shows is in §8.
- **Oblivious HTTP as the floor, Tor above it.** Oblivious HTTP needs
  only HTTPS and one HPKE seal, so a wallet, a mobile app and a web page
  can all use it; a page in an ordinary browser cannot reach Tor. It keeps client addresses
  from the directory only while the relay and directory operators do not
  collude (§3), and does not hide timing from the relay (§8). Clients that
  can run Tor layer it beneath (§8). Requiring Tor instead would shut out
  every client that cannot run it. Async Payjoin [^bip-0077] also reaches
  its directory through Oblivious HTTP.
- **The wallet decides and acts.** A sends requests and reads outcomes. W
  shows its own screen and alone builds, signs and broadcasts, so a
  compromised app can ask for a payment but cannot make one without the
  person's approval in the wallet.
- **One version identifier.** A single offer byte fixes the offer, the
  handshake and the frame format.
  A change to any layout is a new version, refused by the old one, rather
  than a negotiation an attacker could steer.
- **Capabilities, not versions, for message types.** Inside a session a
  message type is added under a WalletHello capability, so a wallet that
  predates it never receives a type it cannot parse (§7).
- **No custom URL scheme for the same-device handoff.** Any app can register
  a scheme, and neither iOS nor Android says which app receives it; an
  explicit intent and a Universal Link reach the one wallet A names (§2.1).
- **A directory that keeps no record of deleted ids.** Refusing a PUT to a
  deleted id would add no replay protection beyond the session's, which
  never polls a consumed id, and would require the directory to remember
  every id it ever held (§3).
- **Orchard receivers only.** From NU8 a wallet may not move value into the
  Sapling pool from outside it (ZIP 219 [^zip-0219]), so a payer holding
  Orchard or Ironwood funds cannot pay a Sapling-only payee, and one such
  payee would make a whole multi-payee request unpayable (rules 1, 4).
- **No transparent recipients.** A transparent output publishes its recipient
  and amount, and in a multi-payee transaction it does so beside the shielded
  payments. A payee who has only a transparent address can be paid from the
  wallet itself, outside the session. An extension under its own WalletHello
  capability can add a transparent payment, as swaps do
  [^draft-keerthi-chandan-zeconnect-swaps].
- **Status and amount in one answer.** A TxStatusAnswer carries a
  transaction's state, height and amount received together, read in one pass
  of the wallet's history, so the parts a payee app decides on cannot
  disagree (§6.5).

## Related work

Each design is described at the revision named in [References].

- **ZIP 321 URIs** [^zip-0321] name one or more payments for a single
  transaction and return nothing to the app that made them (Motivation).
  zeconnect carries a ZIP 321 URI as its request (§6.2) and adds the
  return path.
- **Wallet-to-Wallet Messaging** [^w2w] deposits a first encrypted Envelope
  in a mailbox derived from the wallet's Orchard receiver, and later ones in
  mailboxes derived from the Conversation's secret, which change weekly. All
  are reached over an anonymity network, which zeconnect recommends (§8)
  and does not require. A party holding only
  a wallet's Unified Address can start a Conversation and fetch the
  replies, so it can carry a ZIP 321 request from an app. It differs from
  zeconnect in what it sets out to do. Its key agreement is Orchard's
  Pallas Diffie-Hellman, not post-quantum. It states "There is no forward
  secrecy", and any holder of the wallet's incoming viewing key can read,
  fetch and send in every Conversation started with its addresses. Its
  Envelopes do not authenticate their sender, and its payloads (Ack, Text,
  ZIP 321 request, PCZT) include no payment result. Its server list is
  not yet specified; an open pull request proposes one [^w2w-servers].
  zeconnect binds a session to one offer, derives every
  key from a hybrid KEM exchange that no viewing key reaches, rekeys
  (§5.3), and returns results and status (§6.3-§6.5).
- **Zunker Post** [^zunker-post] implements Wallet-to-Wallet Messaging,
  with mailbox servers reached over Tor on one circuit per request. Its
  post-quantum Pairwise Conversations are an open pull request
  [^zunker-post-pq].
- **Zunker Cosign** [^zunker-cosign] carries the messages between the
  cosigners of a ZIP 48 threshold wallet over Zunker Post. It signs each
  message with a hybrid Ed25519 and ML-DSA-65 identity and encrypts it to
  each recipient with X-Wing, under a long-term key on the recipient's
  card; it has no forward secrecy. It connects cosigners who each hold
  Zcash keys, not an app and a wallet.
- **An injected browser provider** [^window-zcash], proposed as an issue,
  defines `window.zcash` for browser extensions and desktop bridge agents.
  It specifies no transport to a wallet on another device.
- **WalletConnect v2** [^walletconnect] derives a session key by X25519, HKDF-SHA256
  and ChaCha20-Poly1305, and keeps one key for the session's life with no
  rekey; it specifies no post-quantum key agreement. Messages pass a relay
  run by WalletConnect that requires a project ID; the relay sees each
  client's identity key and address, the topic, a tag naming the RPC
  method, and the message size, which is not padded. Account ids follow
  CAIP-10 [^caip-10], at most 128 characters, so a Unified Address with
  Orchard, Sapling and transparent receivers (213 characters) is not an
  account id. A Zcash profile over it [^noir] accepts longer ones when both
  peers do. It returns the transaction id of a
  payment to the app. It requires a balance method and signs messages with a
  transparent secp256k1 key. Its own status table lists no wallet verified
  over WalletConnect; the adapter's other route is a provider a browser
  extension injects.
- **Nostr Wallet Connect** [^nip-47] puts the client's secret key in the
  connection URI and encrypts with NIP-44 between static keys; NIP-44
  lists no forward secrecy and no post-quantum security among its
  limitations [^nip-44]. Relays see public keys, event kinds and timing.
- **Solana Mobile Wallet Adapter** [^mwa] associates through a QR code or
  intent and agrees an ephemeral P-256 key; the wallet is not
  authenticated cryptographically, and a session lasts as long as its
  connection. It is not post-quantum and not store-and-forward.
- **Async Payjoin** [^bip-0077] is the structure §3 and §3.1 follow: a
  store-and-forward directory reached through an Oblivious HTTP relay,
  with the gateway's key configuration from RFC 9540 [^rfc9540] and fixed-size
  encrypted messages. zeconnect derives a new id for every frame from
  session secrets rather than one per session from a public key, uses an
  X-Wing HPKE suite, adds deletion and a retention period for a long-lived
  session, and carries a session rather than one two-message exchange.
- **QRL Connect** [^qrl-connect] pairs an app and a wallet by QR code over
  a relay using ML-KEM-768 alone, with a secret from the QR code as the
  HKDF salt. zeconnect uses the X-Wing hybrid (Rationale, first item) and
  a directory that holds a frame for at least 14 days (§3), where that relay
  buffers a message for up to 5 minutes.
- **Committed confirmation codes** follow ZRTP, RFC 6189 §4.4.1.1 and §7 [^rfc6189]:
  one side commits before it sees the other's contribution, so a short
  code leaves an active attacker one guess.

zeconnect adds, together: post-quantum (hybrid) confidentiality from the
first message; a session between an app that holds no Zcash key and a
wallet; results and status returned over that session; one shielded
transaction paying several recipients (§6.2); and a directory that sees
no client address (§3.1) and frames of one size, of which it can tell only
handshake message 1 from the rest (§8).


# Reference Implementation

The reference implementation is the zeconnect repository [^zeconnect],
licensed under either the MIT or the Apache-2.0 license:

- `core/`: Rust implementation of §1–§7 (offer, handshake, session,
  bodies, Oblivious HTTP client and gateway).
- `ffi/`: the task-level binding over `core` (uniffi), with its Dart
  binding in `dart/zeconnect_wallet`.
- `mailbox/`: the directory and relay of §3 and §3.1, which answer
  browsers' cross-origin requests. The relay forwards to one configured
  directory; it does not serve the `{base}/{relay}` form.
- `web/`: the app side for web pages, the core compiled to WebAssembly
  with a `fetch` mailbox client.
- `diff/`: a second implementation in Python, from this document.
  `connect_ref.py` covers the offer, handshake, bodies and ZIP 321 [^zip-0321] grammar;
  `session_ref.py` covers the session state machine of §5; `ohttp_ref.py`
  covers §3.1. `run.sh` compares each with the Rust core on generated
  inputs.
- `model/connect.pv`: ProVerif [^proverif] model of the pairing, the
  handshake with its confirmation code and both hellos (§6.1), and the
  session: a request with its request code, a status query, a rekey
  offered by either side with the tie rule, the re-sent offer and the
  re-sent accept (§5.3), the first message each way of the new epoch, and
  a Revoke sealed on the previous epoch's chain (§5.4). `model/handoff.pv`
  models §2.2, `model/ohttp.pv` §3.1 and `model/relay.pv` what the
  operators of §3.1 link by pooling records (§8). `model/run.sh` runs them and
  weakened variants (a rule dropped, a secret leaked), each with the
  result it must give.

Status of the implementation, which a reader should weigh:

- It has had no external audit. The evidence is the ProVerif models, the
  second implementation and the published vectors below.
- One developer maintains it. The two implementations and the models share
  that author, so they guard against mistakes in code more than against a
  misreading of this document.
- The author runs both the relay and the directory of the deployed route.
  The trust assumption that different parties operate them does not hold
  there: that operator could link an app's address to its wallet's, and each
  to its mailbox ids. The clients can be given a relay of their own (§3.1),
  but that directory admits only the author's relay, so the separation is
  not available there today.
- One wallet integration exists, in the author's branch of Vizor and in the
  unofficial testnet wallet built from it. No wallet for real money has
  released it.

These Rust dependencies are pinned exactly in `core/Cargo.toml`: `libcrux-kem`
0.0.11, `libcrux-chacha20poly1305` 0.0.11, `libcrux-hkdf` 0.0.10,
`libcrux-sha2` 0.0.10, `hpke-rs` 0.8.1, `bhttp` 0.8.0, `zcash_address`
0.15.1, `zcash_protocol` 0.12.1 and `zip321` 0.11.0. The Python
implementation uses `cryptography` 50.0.2, `kyber-py` 1.2.0 and
`dilithium-py` 1.4.0
(`diff/requirements.txt`). These versions are properties of the
implementations, not of the protocol.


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
