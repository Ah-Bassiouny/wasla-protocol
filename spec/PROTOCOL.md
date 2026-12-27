# Wasla Cryptographic Protocol Specification

**Version 1.0 (draft), 27 December 2026**\
Author: Ahmed Bassiouny, Wasla (independent developer, Egypt) · support@waslachat.app\
Licence: [CC BY 4.0](LICENSE). The code in this repository is under Apache-2.0.

This document describes how Wasla Messenger (iPhone and Android) protects messages, files, calls and
groups: which keys exist, what each one signs or seals, the exact byte formats, and what the servers
Wasla depends on can and cannot see. It was written from the app's code and checked against it. Where
the code and this document disagree, the code is what runs, and the disagreement is a bug in this
document: please report it.

**Status.** Draft 1.0. **This is not an audit**: no independent party has reviewed Wasla's code or this
protocol yet. Before publication the document was checked against the code by AI-assisted reviews
that the developer ran; they are not independent security audits. Section 16 lists the known limits.

**Security properties at a glance.** Each line names the section that explains it and, after
"limit", the known limitation that bounds it (16).

- **No phone number, no address book.** An account is a Wasla ID: an Ed25519 public key made on the phone
  from 12 random words (128 bits). Wasla needs no phone number, real name or email, and never reads the
  address book, so what the relay keeps (contact lists, presence, push tokens) is about random keys, not
  known people. (4.1, 4.2, 6.0; limit: an IP address, a push token or an email the user chose to make
  findable can still tie a key to a person, 14, 16.7.)
- **Strangers can't reach you.** Messages, calls and group invitations are accepted only from contacts,
  and someone becomes a contact only when you accept their signed request (or turn on auto-accept, 6.1). The only others who can
  reach you are members of a group you joined, within that group, and people in a call you are in,
  while it lasts. (6.1, 7.1, 9.1.)
- **Content is end-to-end encrypted on every path:** chat sessions (7), pushes (9.1), files fetched
  later (9.3), files in temporary storage (9.4), status snapshots (9.5), group messages (sent to each
  member separately, 10.3) and call signalling (11). The relay, the push services and Cloudflare carry
  only ciphertext. (Limit: an abuse report emails the messages the reporter chooses in the clear, 16.15.)
- **A key per message.** In a session each message has its own key, wiped after use; each push and each
  stored file has a fresh key. (7.3, 9.1, 9.4; limit: no post-compromise security inside a session, and
  a stolen delivery key opens the pushes sealed to it, up to about 90 days, 16.2.)
- **Post-quantum protection for what can be recorded.** When the other phone's post-quantum key is
  known, chat sessions add ML-KEM-768 to X25519, and pushes use X-Wing (ML-KEM-768 + X25519) when the
  recipient's phone can open them; stored
  files are always wrapped with X-Wing. (7.1, 9.1, 9.4; limit: call media is classical, and a hostile
  relay can keep a first session or push classical by withholding keys, 16.3, 16.4.)
- **The relay can't substitute keys.** Every key a phone publishes is signed by its identity key and
  checked against its Wasla ID, and a contact's keys never go back to older ones. A contact added by QR
  code or by a link that opens Wasla directly is their own key, and safety numbers make a server in the middle
  visible otherwise. (4.2, 4.4, 5.1, 5.2; limit: 16.11, 16.12.)
- **Groups without names on the server.** The relay's copy of a group's list holds no Wasla ID, display
  name, group name or photo in the clear. Members sign under keys made for that one group, and their IDs
  appear only inside parts sealed with the group key. (10.1, 10.2; limit: the relay orders the list and
  can infer who shares a group, 16.5, 16.7.)
- **Little is kept, and not for long.** There is no message mailbox. What the relay or R2 holds for an
  offline phone keeps its content sealed (who and when are listed in 14) and is time-limited: stored files until every recipient has them and at most 48
  hours, status snapshots 25 hours, receipts 6 days, contact requests 7 days. (9, 9.2, 9.4, 9.5, 14.)

**What is in this repository and what is not.** The code for sections 4.2, 4.4, 5, 6.1, 7, 8 (chunking),
9.1 to 9.4, 10.1 and 10.2 is in `src/`. Sections 4.1 and 4.3 (the 12 words and relay sign-in), 6.2
(invite proofs), the object ID in 9.4, 9.5, 10.3 (group messages), 11, 12, 13 and 15 describe app code
that is **not** published here; their test vectors restate the formulas, but no code in this repository
opens them.

| Part | Published here? |
|---|---|
| The cryptographic code: sessions, sealed pushes, receipts, published keys, contact requests, file streaming, stored files, the group ledger and its rules | Yes, Apache-2.0 (`src/`) |
| The native cryptography module the phones run (Kotlin, Swift) | Yes, Apache-2.0 (`native/wasla-crypto/`) |
| This specification and the test vectors | Yes, CC BY 4.0 (`spec/`, `test/vectors/`) |
| The rest of the app (screens, storage, networking), its other native code (calls, the iPhone notification extension) | No |
| The relay, including its side of the group ledger | No |

Every change to this document gets a new version number and a line in the change log at the end.

---

## Contents

Security properties at a glance (above)
1. Conventions
2. Goals and threat model
3. Primitives
4. Identity
5. The keys a phone holds
6. Contacts, contact requests and invite links
7. Chat sessions
8. Transport
9. Delivery when the other phone is offline
10. Groups
11. Calls
12. Key rotation, recovery, backups and moving to a new phone
13. Data at rest
14. What the relay and other providers see
15. Abuse limits
16. Known limitations
17. Test vectors
18. Label registry
19. Design decisions
20. Change log

---

## 1. Conventions

- **Base64** is standard base64 with padding (RFC 4648 §4) unless a field says *base64url*, which is
  RFC 4648 §5 without padding.
- **Text** is UTF-8. `a|b|c` means the strings joined with the ASCII `|` character, with no escaping.
  In every signed text the separators sit in fixed positions and the variable fields are base64,
  decimal integers or values the signer chose, so a signature can't be re-split into other fields.
- **Times** are integer milliseconds since the Unix epoch, written in decimal.
- **JSON** is `JSON.stringify` output: no spaces, keys in insertion order. **Canonical JSON**
  (`canonical()` in `src/crypto/GroupLedgerRules.js`) sorts object keys at every level and skips
  `undefined` values; it is used wherever two phones must hash or sign the same value.
- **‖** is byte concatenation. `HKDF(ikm, salt, info, L)` is HKDF-SHA256 (RFC 5869); an absent salt is
  32 zero bytes, as RFC 5869 defines. Hex is lowercase.
- A **Wasla ID** is a contact's Ed25519 public key in base64 (section 4.2).
- **Labels.** Everything that is signed or used as an HKDF `info`, and every hash used as an
  identifier or a commitment, starts with a fixed label such as `wasla-push-v1`; plain SHA-256
  digests of content inside a labelled signature (the vault's `h`, a file's hash) have none. A key never signs text whose form someone else controls: the only
  server-chosen input ever signed is a 32-byte random nonce inside a fixed label (section 4.3).
  Section 18 lists every label.

## 2. Goals and threat model

### 2.1 Goals

1. Only the two people in a chat (or the members of a group) can read its messages, files, voice
   notes, statuses and call signalling.
2. Nobody has to give a phone number, a real name, an email or an address book to use Wasla, so the
   relay that connects phones holds none of them, unless the user links an email for "Find me" (6.3).
   It routes between random public keys (section 6.0), and it and every provider behind it learn no
   message content and no display names (the names people give themselves and their groups).
3. A contact can be verified in person (safety numbers), so a server that tries to stand in the middle
   is visible to people who compare them; for contacts added by QR code or a link that opens Wasla directly it
   can't stand there at all without changing the code or link (4.2).
4. Content recorded today should stay closed even if X25519 is broken later ("harvest now, decrypt
   later"): sessions, pushes and stored files combine X25519 with ML-KEM-768 between phones that
   support it, under the conditions in 7.1 and 9.1.
5. Losing a phone loses nothing that the 12 words and a backup can bring back.

### 2.2 Parties

| Party | Trusted for | Not trusted for |
|---|---|---|
| The two phones in a chat | Everything | – |
| The relay (`api.waslachat.app`) | Availability; routing between mutual contacts | Confidentiality, integrity, sender identity |
| The relay's host (Railway: the relay and its Redis database) | Availability | Everything the relay is not trusted for; it can see what the relay sees |
| Push services (Apple APNs, Google FCM, Huawei Push Kit; Expo as a fallback) | Delivering a push | Anything inside it |
| Cloudflare (TURN relays, R2 storage) | Availability | Content of calls, connections or stored files |
| Google STUN, the email provider, platform attestation services, Sentry | Their one service (14) | Anything else |
| Anyone on the network | – | Anything |

The relay is assumed to be **actively malicious**: it may drop, delay, replay or reorder anything; it
may hand out old public keys or withhold them; it may try to insert its own keys. Substituting a
contact's keys or forging anything in their name fails a signature check, and a man in the middle is
visible through safety numbers (4.4; the whole trust model is in 2.4). Some things a hostile relay *can* still do are listed in section 16
(downgrades by withholding, holding back group entries). It can always deny service.

### 2.3 Out of scope

- A phone that is compromised while unlocked (malware with the app's privileges, a jailbreak).
- Someone who holds the 12 words: they hold the identity (section 12.4).
- Traffic analysis by a global observer. Section 14 lists the metadata the relay itself sees.

### 2.4 The trust model in one place

**Holds even if the relay is hostile.** It can't read messages, files, statuses, call signalling,
display names or group names (6.1, 7, 9, 10.2), except the name in an invite link opened in a browser
(6.2). It can't forge a message, push, receipt or contact
request from a contact: each is signed, or sealed under a key only the two phones share (6.1, 9.1, 9.2).
It can't put its own key in place of a contact's: an ID scanned from a QR code or taken from a link
that opens Wasla directly is the contact's own key (4.2), and every published delivery or post-quantum key must
carry the contact's signature (5.1, 5.2). It can't add, remove or promote a group member (10.1). It
can't sign in as a user: there is no password to steal, only a signature by the identity key (4.3). It
can't learn a phone number or an address book, because none exists (6.0).

**Depends on the relay behaving.** Delivering at all, on time and in order; not keeping or misusing the
metadata listed in 14; handing out the newest keys, which is what keeps first sessions and pushes
post-quantum (16.4, 16.11); showing every member the same group list (16.5); and giving the right
contacts for IDs it supplies itself: email lookup, the `/add` page in a browser, and the contact list of a
phone restored from the 12 words (16.12, 16.18).

**Depends on the phone.** The 12 words and the keys in the Keychain or Keystore (2.3, 12.4).

What a hostile relay can collect is tied to random keys and IP addresses, not to names or phone numbers
(6.0). Linking a key to a person takes information from outside Wasla.

## 3. Primitives

| Use | Primitive | Library |
|---|---|---|
| Identity and almost all signatures | Ed25519 (RFC 8032) | tweetnacl; native on phones (CryptoKit, `net.i2p.crypto:eddsa`) after a self-test |
| Key agreement | X25519 (RFC 7748) | tweetnacl; native where available |
| Post-quantum KEM in sessions | ML-KEM-768 (FIPS 203) | @noble/post-quantum 0.7.1 |
| Post-quantum KEM for pushes and stored files | X-Wing = ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem, as implemented by @noble/post-quantum 0.7.1) | @noble/post-quantum 0.7.1 |
| Key derivation | HKDF-SHA256, HMAC-SHA256 | @noble/hashes 1.8.0 |
| Chat messages, group private parts, backups, transfer | XSalsa20-Poly1305 (`nacl.secretbox`), `nacl.box` | tweetnacl |
| Pushes, receipts, file pieces, vault wraps | ChaCha20-Poly1305 (RFC 8439) | @noble/ciphers 1.3.0 |
| Files at rest, vault parts, backup media | AES-256-GCM | platform native; `src/media/MediaCipher.js` is the reference |
| Hashes | SHA-256, SHA-512 (safety numbers), SHAKE256 (X-Wing seed expansion) | @noble/hashes, tweetnacl |
| Recovery phrase | BIP-39, English list, 12 words (128 bits of entropy) | @scure/bip39 (app; in this repository only the test vectors) |

Native code (Kotlin and Swift on the phones, published in `native/wasla-crypto/`) is used for speed only.
Ed25519, X25519, X-Wing and file-piece sealing are used only after the native side reproduces a known
answer (a fixed case, or a round trip this code opens); for these, a missing or malformed answer falls
back to the JavaScript code in this repository, which is the reference. File-piece opening, AES-256-GCM
and the text hash (`streamOpen`, `sealBase64`, `openBase64`, `sha256Text`) are platform calls
(javax.crypto, CryptoKit) used without such a check, and AES-256-GCM has no JavaScript fallback once the
native module is there. A well-formed wrong answer would not be caught. iPhone's CryptoKit makes **randomized**
Ed25519 signatures. They verify as normal, but nothing in Wasla may assume that signing the same text
twice gives the same bytes. CryptoKit's verifier is also stricter than tweetnacl's (it refuses a
malleated signature that tweetnacl accepts), so wherever every phone must reach the same verdict (the
group ledger and group cards), tweetnacl's verifier is used on every platform.

**Nonces.** Where a nonce is a counter or a header, it can't repeat under its key. Where it is random, a
repeat is possible in principle but negligible at Wasla's numbers: a 24-byte random nonce never comes
near a collision, and a 12-byte one stays far below the usual limit of 2^32 encryptions under one key
(each push has its own key; a receipt key or a phone's storage key seals thousands of items, not
billions).

| Where | Cipher | Nonce | Why it can't repeat |
|---|---|---|---|
| Chat messages (7.3) | XSalsa20-Poly1305 | 24 random bytes | Each message key is used once |
| Group private parts (10.2), backups (12.3), transfer (12.5) | XSalsa20-Poly1305 | 24 random bytes | 192-bit random nonces: a collision is negligible |
| Sealed pushes v1 and v3 (9.1) | ChaCha20-Poly1305 | 12 random bytes | Each push has its own key (fresh ephemeral key) |
| Delivery-key receipts (9.2) | ChaCha20-Poly1305 | 12 random bytes | One key per pair of delivery keys (30 days): a few hundred receipts, far below 2^32 |
| File pieces, protocol 2 (9.3) | ChaCha20-Poly1305 | The piece header (item, part, number, last) | A fresh key per item; each header appears once |
| Vault key wraps (9.4) | ChaCha20-Poly1305 | Zero | Each wrap key is derived for one object and one recipient and used once |
| Files at rest, vault parts, backup media (13) | AES-256-GCM | 12 random bytes | Random per file or part; a vault object has its own key; the storage key seals one phone's files (thousands), far below 2^32 |

## 4. Identity

### 4.1 The 12 words

A new account generates a BIP-39 mnemonic of 12 English words (128 bits of entropy). The 64-byte BIP-39
seed is computed with the standard PBKDF2-HMAC-SHA512 (2,048 iterations) and an **empty passphrase**.
The **identity key** is the Ed25519 key pair whose 32-byte seed is the first 32 bytes of the BIP-39 seed:

```
bip39Seed   = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic", 2048, 64)
identity    = Ed25519.keyPairFromSeed(bip39Seed[0..32])
```

The same 12 words always give the same identity. They are shown to the user only when they ask to save
them (behind the phone's own lock, or after a warning on a phone that has none), never at sign-up. The same 32-byte seed also feeds the X-Wing key
(5.2) and group member keys (10.2), each through HKDF under its own label; and the identity key's X25519
form opens contact-request names (6.1). Using one Ed25519 key for both signing and X25519 is generally
considered acceptable; we state it so nobody has to find it.

### 4.2 The Wasla ID

The **Wasla ID** is the identity public key in base64 (44 characters, ending in `=`). It has exactly one
valid spelling: the ID is accepted only when `base64(decode(id)) == id` (`isValidPeerId`, app and relay).
The 43rd character carries two spare bits, so without this rule one key would have four valid ID
strings, and four "different" contacts could be the same person (a way around a block).

There are no accounts, usernames or passwords on the server. The ID *is* the account.

Because the ID is the public key itself, there is no key server for identities. A QR code or an invite
link that opens Wasla directly carries the key, and every handshake is checked against it (7.1), so the relay
can't put another key in its place for that contact. "Directly" means the link opens Wasla itself, or is
pasted into it; a link that opens the `/add` web page instead goes through a page the relay serves (6.2),
including its "Open in Wasla" button. Only IDs the relay supplies (email lookup, 6.3;
the `/add` page in a browser, 6.2; a restored phone's contact list, 12.2) start from trusting it.

### 4.3 Signing in to the relay

The relay sends a challenge of 32 random bytes in base64. The phone signs

```
wasla-relay-auth-v1|<Wasla ID>|<challenge>
```

and refuses any challenge that is not exactly 32 bytes of base64. Because the identity key also signs
handshakes, pushes and contact requests, it never signs text whose form someone else controls; every
signed format starts with its own fixed label (section 18), so a signature made for one purpose can't be
replayed as another.

### 4.4 Safety numbers

Two people compare 60 digits to check that nobody sits between them. For each ID:

```
d = "wasla-safety-v1" ‖ key            (key = the 32 bytes of the ID)
repeat 2048 times: d = SHA-512(d ‖ key)
groups = for i in 0..5: (big-endian integer of d[5i .. 5i+5]) mod 100000, as 5 digits
```

The two IDs are sorted as strings; the number is the first ID's 6 groups followed by the second's. Both
phones show the same 60 digits whichever side computes them (`src/crypto/SafetyNumber.js`). Each ID
gives 30 digits (about 100 bits).

## 5. The keys a phone holds

| Key | Kind | Where it comes from | Lifetime | Used for |
|---|---|---|---|---|
| Identity | Ed25519 | The 12 words (4.1) | For ever | Every signature except group-ledger entries and the device proof (15, a separate hardware key); its X25519 form opens contact-request names (6.1) |
| Delivery key | X25519 | Random | Replaced every 30 days; retired keys kept 60 more (at most 4) | Opening pushes (9.1), receipts (9.2), fetched items |
| Long-term post-quantum key | X-Wing | The identity seed (5.2) | Epoch 1 today | v3 pushes, stored files (9.4) |
| Session keys | X25519 (+ ML-KEM-768) | Random, per session | Memory only (7.3) | Chat sessions (7) |
| Group member keys | Ed25519 + X25519 | Identity seed + group + invitation (10.2) | One group | The group ledger (10) |
| Storage key | 32 random bytes | Random | Per installation | Data at rest (13) |

Private keys are kept in the iPhone Keychain or the Android Keystore-backed secure store, readable after
the phone's first unlock ("this device only"), and never in device backups.

### 5.1 Published delivery keys

So that a contact can seal a push to the right key without the two phones ever being online together,
each phone publishes its current delivery public key on the relay, signed:

```
wasla-delivery-key-v1|<Wasla ID>|<key base64>|<ts>
record = { key, ts, sig }
```

The relay hands a record only to mutual contacts. A phone takes a contact's record only if the
signature verifies under the contact's Wasla ID and `ts` is not older than the newest it has seen for
that contact. The newest time remembered is capped at 5 minutes ahead of the receiver's clock (one
record from a clock far ahead would otherwise refuse every honest one), so for a contact whose clock
runs further ahead an older record of theirs can still be accepted. The same rule holds for the
post-quantum records (5.2). So the relay can withhold a record, or serve an older one it still holds, but can never
substitute a key of its own. An old record makes a sender seal to a retired key, which its owner can
still open while it is kept (60 days); the never-backwards rule protects only once the sender has seen
a newer record, and a phone's first lookup (a new or restored phone) takes what the relay gives. A key
learned in a live, signed handshake (the `mbx` field, section 7.1) is always taken.

### 5.2 The long-term post-quantum key (X-Wing)

```
pqSeed(epoch) = HKDF(ikm = identity seed (32 bytes), salt = "wasla-xwing-salt-v1",
                     info = "wasla-xwing-v1|<epoch>", 32)
(pk, sk)      = X-Wing.KeyGen(pqSeed)          (sk is the 32-byte seed, as X-Wing defines it)
```

The key is published on the relay, signed:

```
wasla-pq-key-v2|<Wasla ID>|<epoch>|<pk base64>|<ts>|<p>
```

and also handed to each contact inside the `profile` frame of a session (field `pqk`). `p` = 1 says
the phone can open post-quantum pushes (Android; an iPhone from iOS 26). A contact's checked record is
kept and only replaced by a newer one; holding it is how a phone knows that the contact's Wasla does
post-quantum. The kept records travel in backups and in moves to a new phone; a phone with neither
learns them again (trust on first use, from the relay or the profile frame). Because the key comes from the 12
words, a phone restored from them gets the same key back and can still open a file stored for it before
the restore (with the pointer from its push or its backup, 9.4).

## 6. Contacts, contact requests and invite links

### 6.0 What a contact is

A Wasla contact is a **Wasla ID: a random public key**, made on the phone from 12 random words. It
contains no phone number, no name, no email and nothing else about the person, and Wasla needs none of
them: the display name asked for at sign-up can be anything, stays on the phone, and reaches others
only sealed (6.1), or in the clear in an invite link the user shares (6.2). Wasla never reads or uploads an address book. People add each other by an invite link, a
QR code, or (only if the other person chose to be findable) an email address.

The relay keeps, for each Wasla ID, the list of Wasla IDs it watches, and which pairs watch each other
(60 days). That is what lets it route messages only between people who added each other, and give a
restored phone back its contacts. To the relay this list is a set of random keys: it doesn't know whose
they are. A key can be tied to a real person only through other information: an email the person chose
to link ("Find me", 6.3); the name in an invite link they share, seen by whatever carries the link
(6.2); a report they send (16.15); or the IP address and push token every phone has, matched against
data from elsewhere (Apple, Google or Huawei can tie a push token to the phone). Display names never reach the relay in a form it can read (6.1, 10.2).

So the relay's contact graph is a graph of random keys, not of phone numbers or address-book entries,
and nobody who hasn't installed Wasla appears in it. That is why the metadata in 14 and 16.7 can't be
read as "who is this person" without information from elsewhere.

### 6.1 Requests and answers

Nobody can message or call a Wasla user until that user accepts their contact request.

A request (`kind` = `contact-request`) and its answer (`contact-response`, with `accepted` 0 or 1) are
sent through the relay. The display name and the optional "about" line are **sealed to the recipient**:
a Wasla ID is an Ed25519 public key, which converts to an X25519 key (RFC 7748 birational map), so no
earlier exchange is needed.

```
padded = uint16_be(len) ‖ utf8(text) ‖ zeros        (448 bytes for a name, 640 for "about")
eph    = fresh X25519 key pair;  nonce = 24 random bytes
sealed = base64( eph.pub ‖ nonce ‖ nacl.box(padded, nonce, X25519(recipient ID), eph.secret) )
```

The fixed size hides the name's length. The recipient opens it with the X25519 form of its identity
secret (`SHA-512(seed)[0..32]`, clamped). Because it is sealed to the long-term identity, a name has no
forward secrecy: whoever later gets the recipient's 12 words can open recorded requests. The message is
signed by the sender's identity over

```
wasla-contact-v2|<kind>|<from>|<to>|<sealedName>|<ts>|<0|1>[|invite:<proof>][|about:<sealedAbout>]
```

The signature covers the sealed text, not the name, so the relay can't test guesses against it. A
message whose `ts` is more than 7 days from the receiver's clock is refused. Inside that window the app
also: acts on a request from an existing contact only if it is newer than the last one seen (times kept
sealed on the phone); takes an answer only while its own request to that person is pending; and ignores
an answer ("accepted" or "declined") signed more than 15 minutes before the pending request. An answer
doesn't name the request it answers, so only an answer signed within those 15 minutes before a later
request to the same person could still be replayed against it.

A request from someone already in the contacts (a phone restored from its words) is accepted without
asking and starts a fresh session; every other request needs the user's Accept, unless the user turned
on a separate setting, off by default, that accepts all requests.

### 6.2 Invite links and QR codes

An invite link is `https://api.waslachat.app/add#id=<Wasla ID>&n=<name>&k=<secret>`. The QR code
carries the same link (or the bare ID if making the link fails). `k` is 18 random bytes in base64url,
valid for 7 days, at most 20 kept by the inviter; the name is cut to 60 characters and cleaned of
invisible and direction-changing characters, and always shown with the start of the ID. Whoever sees a
shared link (the app it is sent through, anyone it is forwarded to) sees that name beside the Wasla ID.

Everything is after `#`, so the browser doesn't send it with its request. With Wasla installed, the link
opens the app directly. Without it, the `/add` page that opens is served by the relay and reads the
fragment in the browser only: an honest relay never receives it, a malicious one could change its page
to collect it. The secret `k` itself is never sent on: the requester includes only

```
proof = base64( HMAC-SHA256(key = utf8(secret), "wasla-invite-v1|<from>|<to>") )
```

inside its signed request. It tells the inviter's phone that the request came from its own link (the
app says so); it never accepts the request by itself.

### 6.3 Email lookup ("Find me", optional)

A user may link up to 5 email addresses and make each findable or not. Linking sends a code to the
address, so the relay's identity service and the email provider see the address in the clear. It then
keeps only `HMAC-SHA256(server pepper, "email:" + lowercase(email))` and a masked form (first letter and
domain). A lookup is a signed request: the server sees which ID searched for which fingerprint and
whether it matched. The code email does not contain the Wasla ID. An address that is linked but not
findable is still kept against the ID; unlinking it, or deleting the account, removes these records.
The pepper is the server's own key, so whoever runs the server can check a guessed
address. An ID found this way came from the server, so the chat is marked "found by email" and the app
suggests comparing safety numbers until the user does. Phone-number lookup is not enabled: the app has
no way to link a phone number.

## 7. Chat sessions

Once both phones are online, they talk over a WebRTC data channel (section 8) inside an end-to-end
session made by this handshake (`src/crypto/SecureSession.js`, protocol version 2).

### 7.1 Handshake

The initiator sends `init`; the responder answers `resp`. Each makes a fresh X25519 key pair for this
session only (memory only). Each message is

```
{ v: 2, role, eph, ts, nonce, [replyTo], [mbx], [pq | pqct], sig }
```

- `eph`: the ephemeral X25519 public key; `nonce`: 16 random bytes; `replyTo` (resp only): the init's nonce.
- `mbx`: the sender's current delivery public key, so a contact learns it inside a signed message.
- `pq` (init only): a fresh ML-KEM-768 public key (1,184 bytes), sent when the initiator holds the
  responder's signed post-quantum record (5.2).
- `pqct` (resp only): an ML-KEM-768 ciphertext (1,088 bytes) to the initiator's `pq`.

`sig` is the sender's identity signature over the transcript

```
wasla-kx-v2|<role>|<from>|<to>|<eph>|<ts>|<nonce>|<replyTo or "">|<mbx or "">[|pq:<pq>][|pqct:<pqct>]
```

The post-quantum parts are added only when present, so a handshake without them is byte for byte the
older one. A receiver refuses a handshake whose `ts` is more than 5 minutes from its own clock, whose
role or `replyTo` is wrong, whose keys have the wrong length, or whose signature fails under the claimed
sender's Wasla ID. Because the signed transcript names both sender and recipient, and an answer names the
init's nonce, a relay can't put in an ephemeral key of its own, redirect a handshake to another person,
or pair an old answer with a new init. A handshake is accepted only from a contact, a member of a group both are in, or,
while a group call lasts (and 20 s after), someone in that call; from anyone who isn't a contact only
`group-*` frames are then accepted. Answered init nonces are remembered for 10 minutes, across restarts
when that list can be read, so a replay right after a restart is refused.

**When a session is hybrid.** A handshake is hybrid exactly when the initiator holds the responder's
signed post-quantum record. Such an initiator always sends `pq` and refuses an answer without `pqct`;
the signatures cover both, so the relay can't strip them. An unanswered hybrid handshake never makes
that initiator retry without `pq`: a relay that drops it can delay the session, not turn it classical
from this side. A responder that holds a **contact's** record
still answers a classical init (the initiator may not hold this phone's record yet, and refusing would
leave both phones waiting), and then, about
a second later and unless a call is on, starts a hybrid handshake itself to replace that session (at
most once per contact in 10 minutes); its own frames wait for the new session meanwhile. See 16.4 for
what a hostile relay can still do.

### 7.2 Keys

```
shared = X25519(myEph.secret, theirEph.public)        (all-zero → refused)
       ‖ ML-KEM-768 shared secret                      (hybrid sessions only)
info   = "wasla-session-v2" [+ "-pq"] + "|<initiator ID>|<responder ID>|" ‖ initEph ‖ respEph
okm    = HKDF(ikm = shared, salt = absent, info, 96)
chain(initiator → responder) = okm[0..32]
chain(responder → initiator) = okm[32..64]
session id                   = base64(okm[64..80])
okm[80..96]                  = derived, not used
```

`info` binds both IDs and both ephemeral keys but not `pq`, `pqct`, the times or the nonces; those are
covered by the two signatures, and ML-KEM is IND-CCA. The post-quantum part protects confidentiality
against later decryption of recordings; authentication is Ed25519, so it doesn't stop an active quantum
attacker. Both secrets go into one HKDF, so a hybrid session is never weaker than a classical one: a
recording opens only if X25519 and ML-KEM-768 are both broken. The ML-KEM key is fresh for each
handshake and kept in memory only.

### 7.3 Messages

Each direction has a symmetric HMAC ratchet. For message number `c` (from 0):

```
messageKey = HMAC-SHA256(chainKey, 0x01)
chainKey'  = HMAC-SHA256(chainKey, 0x02)
envelope   = { v: 2, sid, c, n: base64(24 random bytes),
               ct: base64(XSalsa20-Poly1305(messageKey, n, utf8(JSON{ c, sid, m: payload }))) }
```

Each message key is used once and wiped. A receiver accepts a counter up to 1,000 ahead, keeping the
skipped message keys (at most 2,000) in memory until they are used or the session ends; it refuses a
counter it has already used (replay), and commits no ratchet state for a message that fails
authentication. The counter and session ID are checked again inside the ciphertext.

**How long a session lives.** Sessions are in memory only. A session that has just been replaced still
opens (never seals) frames for 30 seconds, for frames that were already on their way. A session ends when the app restarts, when
the peer comes back online after being away and the old session no longer answers, when a frame names
a session the other side doesn't know (a resync), or when the contact sends a new contact request. It is
not renewed on a timer. In practice a session rarely outlives one visit to the app: about 30 seconds
after Wasla leaves the screen its relay link closes (Android) or the app is suspended (iPhone), so when
either phone comes back the old channel no longer answers and a new handshake runs. A session lasts
longer only while both apps stay connected the whole time (both on screen, a long call).

**Properties.** Forward secrecy across sessions (ephemeral keys) and within a session (each message key
is wiped once used and the chain only moves forward; skipped keys are the exception while they are
held, and so are the chain keys passed over while skipping ahead, which are dropped rather than wiped,
best effort in JavaScript in any case). **No
post-compromise security inside a session**: there is no Diffie-Hellman ratchet, so someone who steals a
live chain key can read the rest of that session in that direction, for as long as it lives.

Every app frame (messages, receipts, typing, statuses, profile, call signalling) goes inside this
session. A phone drops plaintext app frames from a peer.

## 8. Transport

- **WebRTC data channels.** One channel per contact carries the session above. Its setup (SDP offer and
  answer, ICE candidates including local network addresses) passes the relay **in the clear and
  unsigned**, so DTLS is not authenticated against the relay: a relay could sit in the middle of the
  DTLS. Only the session above protects the content; ping, pong and chunk headers inside the channel are
  not authenticated (denial of service and timing only). Frames larger than 16 Ki characters are split
  and rebuilt with hard limits on size, number in flight and time (`src/transport/ChunkCodec.js`).
  Large files may use a second data channel of the same connection (section 9.3).
- **ICE.** Google's public STUN servers, and Cloudflare TURN. WebRTC prefers a direct path; TURN carries
  the connection only when there is none, and everything still travels end-to-end encrypted. Every
  connection whose list includes TURN makes an allocation there, used or not, so Cloudflare sees the
  phone's IP address for it. When TURN is available, a phone connects only through it to anyone who
  isn't a contact (except fetches made by the iPhone notification extension), and every call goes
  through it when the user turns on "Hide IP address in calls". That setting covers calls only: the
  chat channel and file fetches with contacts may still connect directly, so contacts' phones can see
  the user's IP address.
- **The relay WebSocket** carries sign-in, presence between mutual contacts, handshakes and data-channel
  setup, sealed envelopes and push-token registration. It never carries a chat message in the clear.

## 9. Delivery when the other phone is offline

There is no server mailbox for messages. What can't go directly is, in order: sealed into a push (9.1),
fetched later phone to phone (9.3), stored for a while on R2 if the sender chose that (9.4), or kept on
the sender's phone until both are online.

### 9.1 Sealed pushes

A short message rides inside the push itself, sealed to the recipient's delivery key. The plaintext is
the same in both versions (the signature label is `wasla-push-v1` in both):

```
body  = JSON(payload)
sig   = Ed25519(identity, "wasla-push-v1|<from>|<to>|<ts>|<body>")
plain = utf8(JSON{ from, to, ts, body, sig })
```

**Version 1** (`{ v: 1, e, n, c }`):

```
eph    = fresh X25519 key pair;   R = recipient's delivery public key
key    = HKDF(ikm = X25519(eph.secret, R), salt = eph.pub ‖ R, info = "wasla-push-v1", 32)
n      = 12 random bytes
c      = ChaCha20-Poly1305(key, n, aad = eph.pub).encrypt(plain)
```

**Version 3** (`{ v: 3, e, q, n, c }`):

```
(q, pqSecret) = X-Wing.Encaps(recipient's published X-Wing key)       (q: 1,120 bytes)
key = HKDF(ikm = X25519(eph.secret, R) ‖ pqSecret,
           salt = eph.pub ‖ R ‖ SHA-256(q), info = "wasla-push-v3", 32)
```

with `n` and `c` as in version 1. A sender uses v3 when the recipient's post-quantum record says `p` = 1
**and** its relay has announced support (`pq`) at a sign-in (once seen, it is kept); otherwise v1. A v3 envelope can't be turned
into a v1 one in transit (the version changes the key, and the signature is inside), but a relay that
doesn't announce `pq`, or withholds a record the sender hasn't seen yet, gets v1 used without anyone
noticing (16.4). Version 2 existed for a few days in December 2026 and was removed: it relied on a
secret both phones had to keep from their last session, and a phone that lost it dropped every push from
that contact. **A v2 envelope is refused everywhere.**

The sender's ID is only inside the ciphertext, so the push service sees no sender; the relay still sees
which signed-in phone handed it over and for whom (section 14). The receiver checks that `to` is itself,
that `ts` is no more than 30 days old and no more than 5 minutes ahead, the signature under `from`, and
that `from` is a contact (or a group member, for `group-*` payloads, and for `group-call-signal` also
someone in a call we are in). Opening needs the recipient's delivery key and writing needs the sender's
identity key, so whoever holds only a delivery key (the iPhone extension, or someone who stole it) can
read pushes sealed to it but can't write one in a contact's name; and because `to` is signed, a
recipient can't pass a push it received to a third person as if it had been sent to them. An envelope
is at most 3,000
characters for v1 and 3,700 for v3 when it goes to a push service (4 KB limit); handed live to a
connected phone it may be up to 46 KB. Text that doesn't fit goes as a preview, and the rest follows by
9.3 or 9.4.

**Replay.** An envelope carries no replay protection of its own inside its 30-day window; the relay or
a push service could deliver it again. Receivers drop a message ID they already have, keep a tombstone
for 31 days for messages that were deleted or disappeared (13), apply edits only if newer, and ring a
call push only if it is under 2 minutes old after correcting for the contact's known clock skew, or
under 5 minutes by raw clocks (the iPhone's native call reader uses a raw 2 minutes).

On an iPhone, pushes are opened by the Notification Service Extension with CryptoKit; it holds the
delivery keys and the X-Wing parts, never the identity key. Calls are rung by a VoIP push opened the
same way.

**What a push may carry.** Messages; edits and deletes of earlier messages; up to 20 earlier messages
under a week old that the recipient hasn't confirmed (Apple keeps only the newest push for a phone that
is offline), never at the cost of the message itself; receipts for messages in the other direction;
call invitations; status updates. The sender's current delivery key may ride beside a message (`dk`),
and is taken only if newer than the one held (5.1).

### 9.2 Receipts and relay notes

- **Signed notes.** "Received", "read" and "played" go, when no channel is open, as a sealed push
  envelope (9.1) of `{ type: 'receipt', data }` carried by the relay (`fetch-signal`, `kind: 'ack'`).
  The same sealed form carries small notes (call signals, preferences, group receipts) as
  `kind: 'note'`.
- **Delivery-key receipts** (`kind: 'ack2'`), made by the iPhone extension, which can't sign:

  ```
  info = "wasla-receipt-v1|<from>|<to>"
  key  = HKDF(ikm = X25519(my delivery secret, their delivery public), salt = "wasla-receipt-v1", info, 32)
  box  = { n: base64(12 random bytes), c: base64(ChaCha20-Poly1305(key, n, aad = info)(JSON{ ids, ts })) }
  note = { kind: "ack2", v: 1, boxes: [box, …] }      (one box per delivery key it holds, at most 5)
  ```

  Only the two phones can compute the key, so only they can have made the note; from and to are in the
  key and the AAD, so a note can't be turned around (reflected) or sent on. Whoever steals one side's
  delivery secret could forge such notes while that key lives, which would stop the other side resending
  those messages. Notes older than 7 days are refused. Group messages use the label
  `wasla-group-receipt-v1` (in the salt, the info and the AAD) with `{ g, ids, ts }` inside: inside an
  `ack2` note the two kinds look the same. The app's own group receipts, though, travel as relay notes
  marked `keep: 1`, so the relay can tell that such a note is about a group (not which group).
- **The receipt box.** For a phone that signed in with that capability, the relay may keep `ack`,
  `ack2` and notes marked `keep: 1` (sealed, as they came, with sender and time) for up to 6 days, at
  most 50 plain notes per contact and 200 in all, and hand them over at the next sign-in until the phone
  confirms them. A "read" note may replace earlier notes from the same contact; its ordering value
  (`snap`) is a plain millisecond time used only by the relay. Phones move ticks forward only.

### 9.3 Fetch on arrival

A photo, voice note, document or long text travels in the push only as a preview. The receiving phone
then opens a short, direct WebRTC connection to the sender's phone and fetches the item; the iPhone
extension can also offer the connection the other way (`serve`), to hand over a file while Wasla is
closed. The relay passes the offer (`{ kind: 'offer', sdp, ids, v }`) and the answer, **in the clear and
unsigned**: it sees both phones' network addresses (local and public) and the IDs of the items asked
for (message IDs, `status:<id>`; for a group file only the message ID). A relay that puts itself in the
middle of that connection learns, beyond the addresses and item IDs above, only sizes and timing,
because the items themselves are sealed and signed.

**Framing.** Over the data channel, text frames are JSON `{ t: 'item' | 'head', id, k, i, n, d }`: item
`id`, its position `k` in this fetch (at most 10 items), piece `i` of `n` (at most 2,000), and `d`, up to
16,384 characters of the sealed envelope; at most 24 MiB of text in all. Also `{ t: 'wait' }` (the
sender is preparing), `{ t: 'done' }` and `{ t: 'none' }` (nothing to give). The opened envelope's
`from` must be the contact asked and its ID the item's. The offer's `v` picks one of two formats;
receivers read both.

**Protocol 1** (`t: 'item'`): the whole item as one sealed push envelope (9.1).

**Protocol 2** (`t: 'head'`, then binary pieces; `src/transport/FileStream.js`): every data URI of at
least 32,768 characters is taken out of the item (replaced by `null`, at most 4 files, 12 MiB in all),
and the item is sealed as one envelope, the **head**, carrying

```
wf2 = { v: 2, key: base64(32 random bytes), parts: [{ path, prefix, size, n, h }] }
      key: one fresh key for all the item's files; n = max(1, ceil(size / 65536));
      h = base64(SHA-256(decoded file bytes))
```

so the sender's signature covers every file's fingerprint. Then each file goes as binary pieces of
64 KiB:

```
header = 0x57 ‖ 0x02 ‖ item k ‖ part p ‖ uint32_be(seq) ‖ last (1 or 0)       (9 bytes)
nonce  = header bytes 2 to 8 (k, p, seq, last: 7 bytes) ‖ 5 zero bytes          (12 bytes)
piece  = header ‖ ChaCha20-Poly1305(key, nonce, aad = header).encrypt(file[seq·65536 .. +65536])
```

The header is both nonce and AAD, so a piece can't be moved, repeated, swapped between files, or the
file cut short without failing; `p`, `seq` and `last` keep nonces apart within the item, and each key is
used for one item only. A binary piece is kept only after its item's head has begun. The joined file
must match the signed SHA-256 or nothing is kept.

The iPhone extension can fetch items itself while Wasla is closed (at most 4 MB, the first item only).
It writes protocol-2 pieces to disk still encrypted, and Wasla opens and checks every piece again when it
imports them.

### 9.4 Temporary storage (vault, optional)

With "Temporary storage for files" on, an item that would go only as a preview is uploaded **once** to
Cloudflare R2, sealed to each recipient, for at most 48 hours; it is deleted as soon as every recipient
confirms it, and at once on delete for everyone, a block or deleting the contact. Direct delivery stays
first: a recipient reads the stored copy only if the item is still a preview a few seconds later.

**Object format 3** (`src/crypto/VaultObject.js`), one part per line (`\n`):

```
WV2
<file 1, sealed>
…
<item, sealed>
<head in the clear: JSON{ v: 3, o, ts, h, to: [{ e, ct, w }, …] }>
```

- `fileKey` = 32 random bytes. Every sealed part is AES-256-GCM under it:
  `base64(nonce (12) ‖ ciphertext ‖ tag)`, each part with its own random nonce. The files are taken out
  of the item as in 9.3.
- The item part is the UTF-8 of `JSON{ m, from, sig }`, where `m` is the *string*
  `JSON{ p: payload without its files, f: [{ path, prefix }] }`.
- `h` = hex SHA-256 of the comma-joined hex SHA-256 digests of each sealed file line's base64 text, in
  order (with no files, SHA-256 of the empty string).
- For each recipient (at most 32), in the order their pushes name them:

  ```
  (ct, ss) = X-Wing.Encaps(recipient's published key, epoch e)
  w        = base64( ChaCha20-Poly1305(wrapKey, nonce = 12 zero bytes, no aad).encrypt(fileKey) )   (48 bytes)
  wrapKey  = HKDF(ikm = ss ‖ s, salt = "wasla-vault-salt-v3", info = "wasla-vault-v3|<o>|<recipient ID>", 32)
  ```

  The zero nonce is safe because each `wrapKey` is used once (a fresh `ss` every time).
- `s` is 32 random bytes per object (sent as 43 characters of base64url, used as its raw 32 bytes). It
  is **never in the object and never in the clear**: it travels only inside sealed envelopes, beside the
  pointer: the sealed push and its `more`, and for a photo status the sealed status snapshot the relay
  keeps up to 25 hours (9.5), (`vault: { o, i, s }`, `i` = the recipient's position), and is kept in the recipient's message
  (and so in its backup) and in the sender's record. So a copy of the object kept by Cloudflare, or a
  leaked link, doesn't open with the recipient's 12 words alone: it also needs `s`, from the push, a sealed
  snapshot, the recipient's phone or its backup. `s` may ride in a classical (v1) push; the wrap still needs the X-Wing
  secret too.
- `sig` = Ed25519 by the sender over
  `wasla-vault-v3|<o>|<from>|<ts>|<h>|<hex SHA-256 of m>|<e:ct:w,e:ct:w,…>`.
- The signature covers the hash of every sealed part, the item and every wrap, so a recipient, who
  holds `fileKey`, can't change the files, the item or another recipient's wrap without the object
  failing to open for everyone.
- The opener requires `o` and the inner `from` to match the push that pointed to it.
- The clear head names nobody: no sender ID and no recipient fingerprint; `e` is 1 for everyone today.
  Format 2 (no `s`, labels `wasla-vault-v2` / `wasla-vault-salt-v2`) is still read, no longer written.

The object ID `o` is the first 22 characters of base64url(SHA-256(`wasla-vault-o|<claim>`)), where the
claim is 32 random bytes (base64url) only the uploader holds and sends in its upload request, so a
recipient who learns `o` from its push can't take the ID first. What is still visible: the relay sees,
live, which signed-in phone uploads an object (and keeps a keyed fingerprint of the uploader for the
object's life), how many recipients it names, and which signed-in phone asks for it; R2 sees each
object's size, upload and download times and IP addresses; the head's number of wraps says how many
recipients there are; and anyone holding the object sees the number of file parts and each part's
length (about each file's size), and the sender's timestamp `ts` in the clear head.

### 9.5 Statuses while the poster is offline

On each status post or delete, the poster's phone sends each contact who may see something one sealed
snapshot (a sealed push envelope, 9.1) listing the statuses that contact may see, padded to steps of
2,048 bytes of the sealed body. The relay keeps one per pair for up to 25 hours. A contact who saw
statuses before and now may see none gets one empty snapshot. So the relay learns who may see something
of a user's statuses, and from one post to the next often who a new status is for; it never learns what
they say. A viewer applies a snapshot only if it is newer than the last it applied; the relay can delay
or withhold the newest one, or hand over an older one the viewer hasn't seen (re-showing, for up to 25
hours, a status deleted meanwhile), but it can't forge or change one. With temporary storage on, a photo
status is stored like a file (9.4), and the relay sees which contacts download it. Who may see a status
is enforced on the poster's phone, and the audience list itself never leaves it.

## 10. Groups

### 10.1 The ledger

A group's membership is a numbered list of signed entries kept by the relay (the **ledger**); every
phone keeps its own copy and checks every entry itself (`src/crypto/GroupLedgerRules.js`, the same file
byte for byte on the relay). **No Wasla ID appears in it**: each member takes part under keys made for
that one group, and each invitation under a one-time key, so the relay can check "was this written by an
admin?" from the ledger alone. A join carries a signature by the new member key (`pop`), so nobody can
join under a key they don't hold; each invitation key and box key can be used once, and a key that was
revoked, used or has left never comes back.

```
entry = { v: 2, g, n, prev, op, by, …open fields, eh?, sig, pop?, enc?, sa? }
body  = entry without sig, pop, enc, sa
hash  = base64( SHA-256( canonical(body) ) )            (the next entry's prev)
sig   = Ed25519(by, "wasla-ledger-v2|" + canonical(body))
pop   = Ed25519(new member key, "wasla-ledger-pop-v2|" + canonical(body))      (join only)
eh    = base64( SHA-256( utf8(enc.c) ) ),  enc.c = base64(nonce (24) ‖ secretbox(private part))
```

The hash and signature cover `eh`, not `enc`, so the relay can drop the private part of an entry about
someone who left without breaking the list. Operations: create, invite, join, decline, revoke, remove,
leave, rekey, admin, meta; at most 32 members and open invitations, 2,000 entries (50 more for entries
that make a group smaller), 8,192 canonical characters an entry (measured without `sa`). The relay adds
its own mark `sa` (Ed25519 over `wasla-ledger-mark-v2|<g>|<n>|<hash>|<t>`) recording when it took each
entry; phones take its key from the relay the first time and keep it (trust on first use), so marks
guard against a relay that lost its data or an old list restored by a removed member, not against a
malicious relay. Reading a group's entries is signed by a member or invitation key
(`wasla-ledger-read-v2|<g>|<from>|<ts>`); keys that left can read the list only up to their exit.

The relay still learns something about who shares a group: members who aren't contacts are put on each
other's watch lists, a group message goes as one envelope per member at the same moment, and ledger
requests come from the members' IP addresses. It **orders** the list: it can't forge an entry, and
because each entry names the hash of the one before and every phone checks the chain from entry 1, it
can't take out, reorder or change an entry inside the list; it can hold the newest entries back from
one member, or show members different validly signed continuations (16.5).
Phones that connect directly tell each other their copy's length and last hash (`group-have`); a
difference makes each read the relay's list again, but they never take entries from each other, so a
relay that keeps showing them different lists is not reported to the user yet.

### 10.2 Keys

```
member keys  = HKDF(ikm = identity seed, salt = "wasla-group-member-v2", info = "<g>|<invitation key>", 64)
creator keys = HKDF(ikm = identity seed, salt = "wasla-group-creator-v2", info = <create salt>, 64)
  → Ed25519 from bytes 0..32 (mk, signs entries), X25519 from bytes 32..64 (bk, receives group keys)
group ID g   = base64url( SHA-256("wasla-group-v2|<creator mk>|<create salt>")[0..16] )
```

A phone can always derive its member keys again from the 12 words, the group and the invitation key.
Member keys differ for every group and every invitation, so the ledgers alone don't show that two groups
share a member (the other signals are in 10.1).
The **group key** `gk` (32 random bytes, numbered epochs) seals each entry's private part with
`nacl.secretbox`, padded with spaces to a multiple of 128 characters. Remove, revoke and rekey start a
new epoch: the new key is boxed (`nacl.box`, from the author's box key) to every remaining member's and
open invitation's box key, its fingerprint `kc` = base64 SHA-256 of `wasla-gk-commit-v2|<g>|<ep>|<gk>`
is open, and the previous key may be sealed under the new one (`pk`) so later joiners can read the
list's history. Byte layouts: `keys[bk]` = base64(nonce (24) ‖ `nacl.box`(gk, nonce, bk, author's box
secret)), `pk` = base64(nonce (24) ‖ `secretbox`(previous gk, nonce, new gk)), each 60 to 200 base64
characters; the `create` entry carries `kc` for epoch 1, where every group starts. `pk` is optional, so an admin can always start a new epoch without the old key; older
keys are then handed over phone to phone. A leave or decline doesn't start an epoch by itself: it marks
the group, and the next member's `rekey` does: when a member's phone next reads the list, and before
any entry with a private part that a phone writes while the group is marked (it writes the `rekey`
first), so no new private part is sealed under a key the leaver held. Any member may rekey while the
group is so marked, an admin at any time. Group keys change when
membership shrinks, never on a timer; member keys never change.

**What the group key protects.** Only the private parts of ledger entries: members' cards, invitees'
Wasla IDs (in the invitation, until answered) and the salt that comes back in a join, the name, photo
and background-photo fingerprints, and the disappearing timer. Every key holder, an invitee who
declines included, can read them. Group messages never use it (10.3). That someone who left can't read
later entries is enforced by the relay (reads signed by a key that left stop at its exit, 10.1) and,
for private parts, by the new epoch. One exception: a `join` is written by the invitee, who isn't a
member yet and can't rekey, so a join written while the group is marked is sealed under the key the
leaver held; its card (the joiner's Wasla ID and delivery key) is readable by the leaver if the relay
ignores the read rule. Apart from that, a relay that ignored the read rule would hand a leaver the open
fields of later entries, not their private parts.

An invitee receives the current group key phone to phone with the invitation, before answering, so it
can read the private parts still on the relay (members' cards and open invitations) even if it declines.
An invitation binds the invitee with an open salted fingerprint `ih` = base64 SHA-256 of
`wasla-invitee-v2|<g>|<ik>|<ID>|<salt>` (the salt comes back inside the join's private part, so the relay, which never sees it, can't test a
guessed Wasla ID against `ih`).

**Names never touch the list.** The group's name and photo are salted fingerprints inside private parts
(`wasla-group-name-v2`, `wasla-group-photo-v2`, `wasla-group-cover-v1`); the name travels only phone to
phone or inside sealed pushes, photos only phone to phone. Members' **cards** are signed by the identity
key with tweetnacl over `wasla-group-card-v3|` + canonical list `[g, mk, bk, id, ik or "", name or "",
dk, ts]` (ID, member and box keys, invitation key, display name, delivery key, time); the card inside the
ledger always has an empty name, and names travel only on cards sent phone to phone.

### 10.3 Group messages

Each group message is signed by its author's identity: `wasla-group-msg-v1|` + canonical
`{ g, id, by, ts, body }`. It is sent to each member separately, over the end-to-end session (7) when a
channel is open, else as a sealed push (9.1) to that member's delivery key. There is no group-wide
message key: every copy is protected like a one-to-one message. Each copy carries the author's signature over the
group ID, message ID and body, and phones also catch up on missed messages from any member they meet,
so a member who passes a message on can't change it, move it to another group, or write one in another
member's name. Removed members can't post because
receivers check the author against their current copy of the list. A message too big for a push may go
as an unsigned preview, accepted only when the push's own sender is the author (the push's signature
authenticates it) and replaced by the signed message later. Files are signed by their fingerprint
(hex SHA-256 of the data URI's UTF-8) and fetched as in 9.3. Phones don't send a new member messages
from before they joined (a rule senders follow; a member could still forward history).

## 11. Calls

- Call invitation, ringing, accept, reject, end and hold travel inside the end-to-end session of
  section 7, or as sealed notes and pushes (9.1, 9.2) when no channel is open. The call push that rings
  a closed phone is sealed like any push. **SDP and ICE candidates go only inside the session**, never
  as relay notes, so the DTLS fingerprints of a call are authenticated by the two identities.
- Media is WebRTC **DTLS-SRTP**, phone to phone, or through TURN on networks with no direct path. The
  DTLS key exchange is classical (WebRTC's own), not post-quantum.
- The camera and microphone stay off until the user accepts a call.
- Group calls (up to 5 people) are a mesh: every pair has its own DTLS-SRTP connection set up inside
  their own session, so nobody can be in a call without a connection of their own to each person. In a
  call outside a group, someone who isn't your contact is vouched for only by whoever added them.

## 12. Key rotation, recovery, backups and moving to a new phone

### 12.1 Rotation

The delivery key is replaced every 30 days; retired keys are kept 60 more days (at most 4), so a push
sealed to an older key still opens, and a stolen delivery key opens at most about 90 days of recorded
pushes. The new key is published (5.1) and sent to contacts in the next handshake and beside messages.
The identity key, the X-Wing key (epoch 1) and group member keys don't rotate. The X-Wing record carries
an epoch so that a later key can replace it, but how a new epoch would be published and checked (so the
relay can't hide it or bring back the old one) is not designed yet; nor is revoking a compromised
identity other than starting a new account.

### 12.2 What the 12 words bring back

- **Yes:** the Wasla ID (identity key), the X-Wing key, group member keys, and the backup key (12.3).
  With the identity, the phone asks the relay for its contact list (if the relay still holds it, 60
  days) and sends each contact a signed reconnect request, which their phones accept without asking if
  they still have the user; contacts' display names come back with their answers. Groups can come back
  from another member who is a contact: their phone hands over the group keys, and the member keys are
  derived again.
- **No, unless there is a backup:** messages, media, your own names for contacts, settings, and groups
  no member gives back.
- **Never:** the hidden-chat code (it is stored only on the phone) and anything sealed to a delivery key
  the new phone never had. Kept post-quantum records come back only with a backup or a move (5.2).

If both the phone and the 12 words are lost, nobody can recover the account, Wasla included.

### 12.3 Backups (optional, off by default)

Backups go to the user's own Google Drive (hidden app folder) or iCloud, encrypted on the phone with
keys from the 12 words:

```
keys      = HKDF(ikm = 64-byte BIP-39 seed, salt = "wasla-backup-salt-v1", info = "wasla-backup-v1", 64)
encKey    = keys[0..32]        (nacl.secretbox for content)
nameKey   = keys[32..64]       (file names)
file name = "wasla-" + hex( HMAC-SHA256(nameKey, "wasla-backup-name|<label>")[0..16] )
blob      = "WB1" ‖ 0x01 ‖ nonce (24) ‖ secretbox(uint32_be(length) ‖ plaintext ‖ zeros)
```

A file holds the base64 of its blob. The padded size (length + 4) goes up to a power of two from 1 KB to
1 MB, then to a whole number of megabytes. Media (format 2) is
`"WB2." ‖ base64(WB1 blob of { p: data URI prefix }) ‖ "." ‖ base64(nonce (12) ‖ AES-256-GCM) ‖ "~" ‖ "A"…`
up to the padded size, under `HKDF(encKey, salt "wasla-backup-media-salt-v2", info "wasla-backup-media-v2", 32)`.
The cloud provider sees opaque file names, padded sizes, when they change, roughly how many media files
there are (one file each), and that the account uses Wasla. Files aren't bound to their names, so the
provider could swap two files or roll one back without the app noticing; it can't read or forge any.

### 12.4 The honest limit

Whoever learns the 12 words *is* the user: they can sign in, sign messages, ledger entries and contact
requests as the user, derive the backup keys and read the user's backups, and derive the member keys of
any group whose ID and invitation key they learn (and so read that group's list). What was sealed to the
X-Wing key needs more than the words: a v3 push also needs the (random) delivery key, and a format-3
stored file also needs its `s`. The words can't open past chat sessions (ephemeral keys) or pushes
sealed to delivery keys they never held.

### 12.5 Moving to a new phone

The new phone shows a QR code `wasla://transfer#v=1&r=<room>&k=<secret>&c=m2`: a random 16-byte room
name for the relay and a random 32-byte secret that travels only through the camera.

```
signalKey ‖ dataKey = HKDF(secret, salt = "wasla-transfer-salt-v1", info = "wasla-transfer-v1", 64)
mediaKey            = HKDF(secret, salt = "wasla-transfer-salt-v1", info = "wasla-transfer-media-v2", 32)
check code          = (uint32_be(HKDF(secret, salt = "wasla-transfer-salt-v1",
                        info = "wasla-transfer-check-v1", 4)) mod 1,000,000) as "ddd ddd"
```

`signalKey` seals what passes through the relay, `dataKey` what goes over the direct channel. Every
message is `nacl.secretbox` sealed and carries the sender's role and a sequence number, so the relay
can't read, alter, replay, reorder or reflect anything; media pieces are AES-GCM under `mediaKey` with
their item and piece numbers inside. Nothing, the 12 words included, leaves the old phone until its
owner confirms on it. Both phones show the six-digit check code. **It adds nothing cryptographic**: it
lets the user check that the phone in their hand is the one connected. Whoever showed the QR code can
show the same digits, so a match proves nothing about a QR code received from someone else; the old
phone also says whether the new one is on its Wi-Fi.

**One phone per account.** An account is signed in on one phone at a time. When a second phone signs
in with the same identity, the relay closes the first one's connection, and that phone stops
reconnecting until its user chooses to use Wasla there again (which signs the other phone out) or to
remove it. Its direct channels and sessions are dropped, so contacts don't keep sending there.

## 13. Data at rest

- The message database is **SQLCipher**, keyed with `HKDF(storage key, info = "wasla-sqlcipher-v1", 32)`.
- Text fields are additionally sealed with `nacl.secretbox` under the storage key (prefix `wx1:`).
- Photos, voice notes, documents and videos are AES-256-GCM files under
  `HKDF(storage key, info = "wasla-media-at-rest-v1", 32)`.
- The storage key is 32 random bytes in the Keychain / Keystore-backed store ("after first unlock, this
  device only"). The database and media are excluded from iCloud and Android cloud backups; any copy made
  another way stays encrypted under a key that doesn't leave the device.
- Deleted and disappeared messages leave a tombstone for 31 days (hex SHA-256 of
  `wasla-tombstone-v1|<chat>|<message>`) so a replayed push can't bring them back.
- Hidden chats are behind a 4–6 digit code stored as a salted scrypt hash. They hide chats from people
  using the phone, not from forensic analysis: with the keychain item, the code is easy to guess.

## 14. What the relay and other providers see

The table is about what each party can see. Remember what none of them ever has from Wasla: a phone
number, an address book, or a user's name (6.0). None of the parties below can read content or forge a
message (2.4); the table is the metadata that remains.

| Who | Sees or keeps | Never sees |
|---|---|---|
| Relay | Wasla IDs (random keys) that sign in; IP addresses; when Wasla is on screen; presence between **mutual** contacts; each ID's list of watched IDs and changes to it (60 days); who sends a sealed envelope, note or call push to whom and when, live; until delivered: contact requests and answers with from, to and time (7 days, including whether it came from an invite link, was accepted or declined, or is a restored phone's reconnect), "waiting" markers (24 h), the receipt box (6 days), status snapshots (25 h); push tokens with platform, provider and whether notifications are allowed; published delivery and post-quantum keys (60 days); ledger entries (no IDs, names or group names); data-channel setup in the clear (network addresses, fetched item IDs); vault uploads and downloads (9.4); device-proof records (platform, public key, counter, time); keyed fingerprints for statistics and quotas; rate-limit counters by IP address or by ID (24 h) or by a keyed IP fingerprint (2 days); the iPhone extension's fetch-ticket hash (180 days) | Message content, files, status content, display names, group names, contacts' phone numbers or address books (none exist) |
| Identity service (part of the relay, only with "Find me") | Linked email addresses while sending the code; then an HMAC fingerprint and a masked form; who searched for which fingerprint | – |
| Push services | The device token; when a push went, its size, priority and kind (message, call, wake-up, contact request); Wasla's fixed notice texts and rare service announcements, in plain text | Content, Wasla IDs, and the sender of any push |
| Google STUN | The phone's IP address and the time of each connection attempt | Anything else |
| Cloudflare TURN | The phone's IP address for every connection whose list includes TURN; for a relayed connection, both IP addresses, its duration and amount of data | Content; Wasla IDs (TURN credentials name no one and are shared by every phone for an hour) |
| Cloudflare R2 | Stored object sizes, upload and download times and IP addresses (only with temporary storage on); for speech models, each download's IP address | Content, Wasla IDs |
| Email provider | Addresses that get a code, and the code | Anything else |
| Platform attestation (Play Integrity, Huawei Safety Detect, App Attest) | That Wasla on this device asked for a proof | Anything else |
| Google Drive / iCloud | Opaque backup file names, padded sizes, times, the number of media files; which of its accounts (the user's own) holds a Wasla backup | Content; nothing in the clear names a Wasla ID or a contact |
| Sentry (crash reports) | Device model, OS, app version, error details, anonymous call and delivery counts, the IP address it is reached from | Names, Wasla IDs, message content |

Statistics are counts. Phones are counted in HyperLogLogs of a keyed fingerprint of their ID (daily for
40 days, plus one running count); the key isn't in the database, but whoever holds the server's key
(the operator) could test whether a given ID was counted. The same holds for the other keyed
fingerprints the relay keeps (email lookup, vault quotas, request counters). The relay logs no message
content and no IDs in its call, request or ledger logs.

## 15. Abuse limits

A Wasla ID is a key pair anyone can make, so the relay limits what costs money. A phone may register a
**device proof** (Android Play Integrity or Huawei Safety Detect, iPhone App Attest), whose nonce is
bound to a key in the phone's secure hardware; each sign-in then also carries that key's signature over
`wasla-device-v1|<id>|<challenge>`. The relay keeps the platform, the public key, its counter (iPhone)
and the time. Temporary storage requires a proof. The relay may limit accounts without a proof (for
example fewer contact requests to strangers a day, or no TURN), but never refuses them sign-in,
messages or calls. Contact requests are signed, sealed and rate-limited; signals from non-contacts are
ignored.

## 16. Known limitations

Each item says who would have to act. Items 3, 4, 5, 11, 12 and 18 mostly need Wasla's own relay to
act against its users, and even then content stays encrypted and signed (2.4). Items 2 and 6 need keys taken
from the user's phone. Items 7, 8 and 9 are what the relay sees when it behaves. Items 10, 13, 14, 15
and 16 concern a contact, a cloud provider, the person reporting or someone holding the phone; 1 and 17
are about assurance. None of them lets the relay forge a message or a signature, or replace the key of a
contact added by QR code or by a link that opens Wasla directly, and what the server sees is tied to random keys, not to phone numbers or names (6.0). They are listed so
that nothing is left for a reader to find out on their own.

1. **No independent audit** yet, and only this cryptographic code is published, with test vectors (17)
   so any implementation can be checked against it.
2. **No post-compromise security inside a session** (7.3): there is no DH ratchet, and a session is
   not renewed on a timer. It usually ends within one visit to the app (either phone leaving the
   screen for half a minute and coming back starts a new one), but while both stay connected it goes
   on. Someone who steals a live chain key reads that direction for as long as the session lives. A
   stolen **delivery key** is worth more than a stolen session: it opens every push and fetched item
   sealed to it while it was current or kept (5.1, up to about 90 days) and recorded on their way,
   though not v3 pushes without the X-Wing key as well. Either theft needs keys from inside the app or
   its secure store (2.3), and neither gives the identity key, so the thief can't start a session or
   sign a push as the user.
3. **Call media is classical** (DTLS-SRTP), and the chat channel's DTLS is not authenticated against
   the relay (8); only the session protects chat content, so a relay in that DTLS sees sealed frames,
   their sizes and timing. A call's own DTLS fingerprints travel only inside the session (11), so call
   media can't be intercepted that way; a recording of a call could be opened later only by breaking
   WebRTC's classical key exchange.
4. **Post-quantum depends on what the relay lets through at first.** A classical session or push is
   still end-to-end encrypted; what is lost is protection of recordings against a future quantum
   computer. A contact's checked record is kept for good (5.2) and also arrives inside the session
   (`pqk`); once a phone holds it (and can read its record store), every handshake it starts with that
   contact is hybrid, so the relay
   can only block it, not make it classical. Before that, a relay that withholds records from both, or
   drops the hybrid handshakes, keeps sessions classical without anyone noticing (for someone who is
   only a group or call member, not a contact, only the initiator's record counts). A push is v3 when
   the recipient's record says so and the relay has announced support at least once (kept from then
   on). iPhones before iOS 26 can't open v3 pushes, so pushes to them are classical.
5. **The relay orders each group's list** (10.1). It can't forge an entry, but it can hold entries back
   from one member, or show different members different signed continuations. A member who is never
   shown a "remove" keeps treating that person as a member and keeps sending them messages. It can't
   add a member or forge a removal: every invitation and removal must be signed by an admin's member
   key, and a join by an open invitation key plus the new member key (`pop`) (10.1).
6. **The 12 words are the identity** (12.4). They are readable by the app in the background (it must
   sign), so they are only as safe as the phone. They are kept in the secure store ("this device only",
   never in device backups, 5), leave the phone by Wasla only in a move its owner confirms on it (12.5)
   or if the user copies them (wiped from the clipboard after 30 s), and are shown behind the phone's
   own lock, or after a warning on a phone that has none. The post-quantum key is derived from them too, and an
   identity can't be revoked: words that leaked mean a new account.
7. **Metadata.** Wasla holds no phone numbers, names or address books (6.0), but the relay sees who is
   in touch with whom as each item passes, keeps the graph of which random IDs added each other (60
   days), though without other information (6.0) it can't tell whose IDs they are, and keeps the waiting
   items listed in 14 until delivered. Group membership can be inferred from timing, watch lists and IP
   addresses (10.1); the ledger itself names no one. Deleting an account removes its own records; entries it left in others' boxes expire on their
   own.
8. **Little padding.** Contact names, backups, status snapshots and group private parts are padded;
   messages and pushes are not, so a push's size shows roughly how long a text is (seen by the relay and the push service, beside
   random IDs and device tokens; never the text), and v3 against v1 shows
   whether the recipient's phone does post-quantum.
9. **Keyed fingerprints** (statistics, email lookup, quotas) protect against a leaked database, not
   against whoever runs the server. For statistics and quotas that tells the operator nothing beyond the
   IDs it already sees at sign-in; for email lookup it can confirm a guessed address, only for users who
   linked one.
10. **No deniability for signed formats.** Pushes, group messages, contact requests and stored items
    carry the sender's identity signature over their content, so a recipient can show a third party who
    wrote them. Messages inside a session are authenticated only by the session keys. The same
    signatures are what stop the relay or anyone else from forging them.
11. **A relay can serve an old delivery key** of a contact's (5.1); the contact still holds its private
    half for 60 days, so the relay can't read what is sealed to it unless that key was also stolen. A
    new or restored phone takes the first records it is given (trust on first use), but every delivery
    and post-quantum key must carry the contact's signature, so that lookup decides only which of the
    contact's own keys is newest, never whose key it is.
12. **Safety numbers are manual.** An ID scanned from a QR code, or taken from an invite link that opens
    Wasla directly, is the person's own key, so the relay can't stand between them. A contact found by email
    (6.3), or added through the `/add` page in a browser (6.2), starts from an ID the relay gave: a user
    who never compares safety numbers trusts the relay for that first key. The app marks contacts found
    by email and suggests comparing until the user does.
13. **"Hide IP address in calls" covers calls only** (8); the iPhone extension's own fetches don't
    follow the TURN-only rule for non-contacts. Anyone else who isn't a contact connects only through
    TURN when it is available, so apart from that exception only accepted contacts can learn the user's
    IP address directly.
14. **Backups** can be swapped or rolled back by the cloud provider without the app noticing (12.3); it
    can't read or forge any file, so at worst a restore brings back older or mixed data.
15. **Reporting abuse** sends, only when the reporter chooses to and from their own email app, the
    messages they pick, with the reported Wasla ID and the name they saved for them, unencrypted, to
    Wasla, which also learns the reporter's email address.
16. **Hidden chats** hide from people using the phone, not from forensic analysis (13).
17. **Native cryptography is checked only by known answers.** The module's (`native/wasla-crypto/`)
    signatures, key agreement, X-Wing and file-piece sealing are used only after they reproduce known
    answers from this code; its file-piece opening, AES-GCM and text hash are not checked that way (3). It has no automated
    tests of its own, and the iPhone notification extension's cryptography (Swift) is not in this
    repository.
18. **A phone restored from the 12 words** (with or without a backup) takes the contact list the relay
    gives (12.2) and sends a reconnect request to every ID the backup doesn't already have: an ID the
    relay adds there and answers for becomes a contact under a name it chose. It can't take the place of
    an existing contact's ID (4.2).

## 17. Test vectors

`test/vectors/vectors.json` holds fixed inputs and expected outputs, and `test/vectors.test.js` checks
them. They show that the published code matches the formulas, not that the app's workflows are safe: the
app's own tests (two phones against a simulated relay, group ledgers, backups, the notification
extension's rules) are not published, and native Kotlin and Swift code has no automated tests. Two kinds:

- **Built from the formulas** (with tweetnacl and @noble, fixed keys, nonces and randomness; only the
  byte and base64 helpers of `src/crypto/encoding` are shared, and those are tested on their own), then
  **opened by the code in `src/`**: the delivery-key record, the X-Wing key, the session key schedule and
  first message, sealed pushes v1 and v3, delivery-key receipts (one-to-one and group), the protocol-2
  pieces, the vault object (format 3) and a sealed contact request. For the post-quantum record, `src/`
  builds the signed text and the test checks the signature with tweetnacl.
- **Formulas restated, no published code opens them**: identity from the 12 words (checked with
  @scure/bip39), relay sign-in, the vault object ID, the invite proof, backup and transfer keys. They
  describe app code that isn't here (see the top of this document).
- **Produced by the code and kept as regression values**: safety numbers and group IDs / member keys.

Every input is in the file, so another implementation can rebuild them.

Negative cases check that the code refuses a v2 envelope, a push for someone else, a stale push, a
changed ciphertext, a reflected receipt, a moved file piece, and a vault object without its secret, with the wrong one or from another sender, and
that the vault's clear head contains neither the sender's nor the recipient's Wasla ID.
Regenerate with `MAKE_VECTORS=1` (see the README).

## 18. Label registry

Labels marked *(app)* belong to app code that is not in this repository.

| Label | Where |
|---|---|
| `wasla-relay-auth-v1` *(app)* | Relay sign-in (4.3) |
| `wasla-safety-v1` | Safety numbers (4.4) |
| `wasla-delivery-key-v1` | Published delivery key (5.1) |
| `wasla-xwing-salt-v1`, `wasla-xwing-v1` | X-Wing seed (5.2) |
| `wasla-pq-key-v2` | Published post-quantum key (5.2) |
| `wasla-contact-v2` | Contact requests and answers (6.1) |
| `wasla-invite-v1` *(app)* | Invite proof (6.2) |
| `wasla-kx-v2` | Session handshake (7.1) |
| `wasla-session-v2`, `wasla-session-v2-pq` | Session keys (7.2) |
| `wasla-push-v1`, `wasla-push-v3` | Sealed pushes (9.1) |
| `wasla-receipt-v1`, `wasla-group-receipt-v1` | Delivery-key receipts (9.2) |
| `wasla-vault-v2`, `wasla-vault-v3`, `wasla-vault-salt-v2`, `wasla-vault-salt-v3` | Temporary storage (9.4) |
| `wasla-vault-o` *(app)* | Vault object ID (9.4) |
| `wasla-vault-to-v1` | Vault format 1 recipient tag (no longer written or read) |
| `wasla-ledger-v2`, `wasla-ledger-pop-v2`, `wasla-ledger-read-v2`, `wasla-ledger-mark-v2` | Group ledger (10.1) |
| `wasla-ledger-mark-v1` *(relay)* | Derivation of the relay's mark key (10.1) |
| `wasla-group-v2`, `wasla-group-member-v2`, `wasla-group-creator-v2`, `wasla-gk-commit-v2`, `wasla-invitee-v2` | Group keys (10.2) |
| `wasla-group-name-v2`, `wasla-group-photo-v2`, `wasla-group-cover-v1`, `wasla-group-card-v3` | Group names, photos and cards (10.2) |
| `wasla-group-msg-v1` *(app)* | Group messages (10.3) |
| `wasla-backup-salt-v1`, `wasla-backup-v1`, `wasla-backup-name`, `wasla-backup-media-salt-v2`, `wasla-backup-media-v2` *(app)* | Backups (12.3) |
| `wasla-transfer-salt-v1`, `wasla-transfer-v1`, `wasla-transfer-media-v2`, `wasla-transfer-check-v1` *(app)* | Moving phones (12.5) |
| `wasla-sqlcipher-v1`, `wasla-media-at-rest-v1`, `wasla-tombstone-v1` *(app)* | Data at rest (13) |
| `wasla-device-v1`, `wasla-attest-v1` *(app)* | Device proof (15) |
| `wasla-callhandle-v1`, `wasla-http-v1` *(app)* | iPhone Recents handle; signed requests to the identity service |

## 19. Design decisions

Considered and not adopted in this version: a request ID in contact answers (the 15-minute rule in 6.1 already
leaves only a small window, and it would protect nothing until every phone sends it); a
"post-quantum only" mode (refusing a classical handshake would leave phones without each other's
record unable to connect, and call media is classical anyway); a session age limit or a Diffie-Hellman
ratchet (sessions rarely outlive one visit to the app; a ratchet needs its own design); rotating the
X-Wing key (it is derived from the 12 words, which are what an attacker would steal).

## 20. Change log

| Version | Date | Change |
|---|---|---|
| 1.0 (draft) | 26 Dec 2026 | First version, corrected after five AI-assisted reviews run by the developer (not independent audits). |
| 1.0 (draft) | 27 Dec 2026 | Corrected after comparing the published code with this document, section by section (AI-assisted, run by the developer); design decisions added (section 19). Then, after five more AI-assisted reviews of how it states Wasla's properties: security properties at a glance, the trust model (2.4), what each protection stops, who must act for each limitation, limitation 18, and corrections where it said too much or too little. |
