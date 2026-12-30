# Wasla protocol

The cryptographic core of [Wasla](https://waslachat.app), a free messenger for iPhone and Android with
no phone number, published so anyone can check how it works.

**Read the specification: [spec/PROTOCOL.md](spec/PROTOCOL.md)** (*Wasla Cryptographic Protocol
Specification*, version 1.0 draft).

In short: an account is a random public key made on the phone, with no phone number or address book.
Only people you accepted (and members of a group you joined) can reach you. Content is end-to-end
encrypted on every path, including pushes and files waiting for a phone that is offline. Chat sessions,
pushes and stored files add post-quantum ML-KEM-768 when the other phone's key is known; call media stays
classical. The relay's copy of a group holds no IDs or names in the clear. The specification opens with
a list that says where each property is explained and what limits it, and the code that does this
cryptography is published here with test vectors.

**Status: draft.** Nothing here has had an independent security audit yet. The code was copied from
Wasla 1.6.0.

## What is here

| Folder | What | Licence |
|---|---|---|
| `spec/` | The specification: identity, contacts, chat sessions (signed X25519 handshake, hybrid ML-KEM-768), sealed push delivery, files, groups, calls, backups, what the servers can and can't see, known limitations | CC BY 4.0 |
| `src/crypto/` | Encoding, Ed25519 / X25519 wrappers, the session, sealed pushes (v1, v3 with X-Wing), post-quantum keys, delivery receipts, published delivery keys, contact requests, the group ledger and its rules, stored files | Apache-2.0 |
| `src/transport/` | File streaming (protocol 2: a signed head, 64 KB ChaCha20-Poly1305 pieces) and message chunking | Apache-2.0 |
| `src/media/` | The AES-256-GCM functions the stored files use | Apache-2.0 |
| `native/wasla-crypto/` | The app's native cryptography module (Kotlin for Android, Swift for iPhone): AES-256-GCM, SHA-256, Ed25519, X25519, X-Wing, the protocol-2 file pieces. Thin wrappers over the platform's libraries (CryptoKit; BouncyCastle 1.80 and `net.i2p.crypto:eddsa` on Android) | Apache-2.0 |
| `test/` | The app's own tests for that code, and test vectors | Apache-2.0 |
| `test/vectors/` | Test vectors for the main formats in the spec (`vectors.json`), checked by `test/vectors.test.js` | Apache-2.0 |

The files in `src/crypto/` and `src/transport/` are the app's own, unchanged except for import paths.
`src/media/MediaCipher.js` is an excerpt of the app's `database/MediaCipher.js`: the two AES-GCM
functions stored files use, without the app's native branch (their JavaScript lines are unchanged).
Comments are the app's own and sometimes refer to its internal notes and files, which are not
published. The app also runs some of these steps natively (Kotlin, Swift) for speed; it checks the
native signatures, key agreement, X-Wing and file-piece sealing against this JavaScript before using them and
falls back to it, so this is the reference.
The native module is in `native/wasla-crypto/`, as the app builds it (an Expo module); it has no tests
of its own here, and the tests in `test/` don't run it: `shims/` makes every function take its
JavaScript path.

`src/` is a reference, not a package: `src/crypto/SecureSession.js` imports
`react-native-get-random-values`, which only the test setup replaces.

What is **not** here: the rest of the app (screens, storage, networking) and the relay server. The
spec says which of its sections describe code that isn't in this repository.

## Running the tests

```
npm install
npm test
```

Node 20.19 or later (22 LTS recommended).

Most vectors in `test/vectors/vectors.json` are built step by step from the spec's formulas, with
fixed keys, nonces and randomness, and then opened by the code in `src/`, so the spec and the code are
tested against each other; every input is in the file. To write them again after a deliberate format
change: `MAKE_VECTORS=1 npm test` (Windows PowerShell: `$env:MAKE_VECTORS=1; npm test`).

## Reporting a problem

See [SECURITY.md](SECURITY.md).
