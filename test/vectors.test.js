/**
 * Test vectors for spec/PROTOCOL.md (section 17).
 *
 * Most vectors are built HERE, step by step, from the spec's formulas with tweetnacl and @noble, with
 * fixed keys, nonces and randomness, and then opened by the code in src/. So the spec and the code are
 * tested against each other, and every input an independent implementation needs is in the JSON.
 * Safety numbers and group IDs / member keys are produced by the code itself (regression values).
 *
 *   npm test                    checks test/vectors/vectors.json
 *   MAKE_VECTORS=1 npm test     writes it again (only after a deliberate format change)
 */
import fs from 'fs';
import path from 'path';
import nacl from 'tweetnacl';
import { mnemonicToSeedSync } from '@scure/bip39';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { gcm } from '@noble/ciphers/aes';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';

import { utf8Encode, toB64, fromB64, concatBytes, isValidPeerId } from '../src/crypto/encoding';
import { computeSafetyNumber } from '../src/crypto/SafetyNumber';
import { signDeliveryKey, verifyDeliveryKey } from '../src/crypto/DeliveryKeyRecord';
import { pqSeedFrom, pqKeyPairFromSeed, pqKeyText, decapsulate } from '../src/crypto/PqKeys';
import { verifyHandshake, SecureSession } from '../src/crypto/SecureSession';
import { openPush } from '../src/crypto/SealedPush';
import { openDeliveryReceipt, openGroupDeliveryReceipt } from '../src/crypto/DeliveryReceipt';
import { openContactMessage } from '../src/crypto/ContactRequest';
import { parsePiece, openFiles, splitMedia } from '../src/transport/FileStream';
import { openVaultObject, readVaultHead } from '../src/crypto/VaultObject';
import { rules, memberKeys, creatorKeys } from '../src/crypto/GroupLedger';

const FILE = path.join(__dirname, 'vectors', 'vectors.json');
const NOW = 1798243200000; // 26 Dec 2026 00:00 UTC: every vector's "now"
const MAKE = Boolean(process.env.MAKE_VECTORS);

// ─── Fixed inputs ────────────────────────────────────────────────────────────

const bytes = (n, f) => Uint8Array.from({ length: n }, (_, i) => f(i) & 255);
const hex = bytesToHex;
const u8 = hexToBytes;
const b64url = (b) => toB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function identityFromSeed32(seed32) {
  const kp = nacl.sign.keyPair.fromSeed(seed32);
  return { seed: seed32, secretKey: kp.secretKey, publicKey: kp.publicKey, id: toB64(kp.publicKey) };
}

const ALICE = identityFromSeed32(bytes(32, (i) => i + 1));
const BOB = identityFromSeed32(bytes(32, (i) => 200 - i));
const boxPair = (seed) => nacl.box.keyPair.fromSecretKey(seed);
const ALICE_DK = boxPair(bytes(32, (i) => i * 3 + 11)); // delivery keys
const BOB_DK = boxPair(bytes(32, (i) => i * 5 + 17));
const BOB_PQ_SEED = hkdf(sha256, BOB.seed, utf8Encode('wasla-xwing-salt-v1'), utf8Encode('wasla-xwing-v1|1'), 32);
const BOB_PQ = xwing.keygen(BOB_PQ_SEED);

/** A file of n bytes: byte i = (i * 13 + 1) mod 256 (so the JSON doesn't have to carry it). */
const testFile = (n) => bytes(n, (i) => i * 13 + 1);

/** X25519 secret for an Ed25519 secret key (section 6.1): SHA-512 of the seed, clamped. */
function edSecretX(edSecretKey) {
  const x = nacl.hash(edSecretKey.subarray(0, 32)).slice(0, 32);
  x[0] &= 248; x[31] &= 127; x[31] |= 64;
  return x;
}

/** Section 9.3: one protocol-2 piece. */
function piece(key, k, p, seq, last, plain) {
  const h = new Uint8Array([0x57, 2, k, p, (seq >>> 24) & 255, (seq >>> 16) & 255, (seq >>> 8) & 255, seq & 255, last ? 1 : 0]);
  const nonce = new Uint8Array(12);
  nonce.set(h.subarray(2, 9), 0);
  return { header: h, nonce, frame: concatBytes(h, chacha20poly1305(key, nonce, h).encrypt(plain)) };
}

/** Section 9.3: every piece of the given files under one key. */
function piecesFor(key, k, files) {
  const out = [];
  files.forEach((file, p) => {
    const n = Math.max(1, Math.ceil(file.length / 65536));
    for (let seq = 0; seq < n; seq++) out.push({ p, seq, ...piece(key, k, p, seq, seq === n - 1, file.subarray(seq * 65536, (seq + 1) * 65536)) });
  });
  return out;
}

// ─── Building the vectors from the spec's formulas ───────────────────────────

function makeVectors() {
  const v = { version: '1.0', now: NOW, note: 'Byte values are hex unless the field name ends in B64. testFile(n): byte i = (i * 13 + 1) mod 256.' };
  v.keys = {
    alice: { ed25519Seed: hex(ALICE.seed), waslaId: ALICE.id, deliverySecret: hex(ALICE_DK.secretKey), deliveryPublic: hex(ALICE_DK.publicKey) },
    bob: { ed25519Seed: hex(BOB.seed), waslaId: BOB.id, deliverySecret: hex(BOB_DK.secretKey), deliveryPublic: hex(BOB_DK.publicKey), xwingSeed: hex(BOB_PQ_SEED) },
  };

  // 4.1 / 4.2 Identity from the 12 words
  const bip39Seed = mnemonicToSeedSync(MNEMONIC);
  const me = identityFromSeed32(bip39Seed.slice(0, 32));
  v.identity = { mnemonic: MNEMONIC, passphrase: '', bip39Seed: hex(bip39Seed), ed25519Seed: hex(me.seed), waslaId: me.id };

  // 4.3 Relay sign-in
  const challengeB64 = toB64(bytes(32, (i) => i * 9));
  const authText = `wasla-relay-auth-v1|${me.id}|${challengeB64}`;
  v.relayAuth = { waslaId: me.id, challengeB64, text: authText, sigB64: toB64(nacl.sign.detached(utf8Encode(authText), me.secretKey)) };

  // 4.4 Safety numbers (regression: produced by the code)
  v.safetyNumber = { idA: ALICE.id, idB: BOB.id, digits: computeSafetyNumber(ALICE.id, BOB.id).join(' ') };

  // 5.1 Published delivery key
  const dkB64 = toB64(BOB_DK.publicKey);
  const dkText = `wasla-delivery-key-v1|${BOB.id}|${dkB64}|${NOW}`;
  v.deliveryKey = { waslaId: BOB.id, keyB64: dkB64, ts: NOW, text: dkText, sigB64: toB64(nacl.sign.detached(utf8Encode(dkText), BOB.secretKey)) };

  // 5.2 X-Wing key from the identity
  const pqText = `wasla-pq-key-v2|${BOB.id}|1|${toB64(BOB_PQ.publicKey)}|${NOW}|1`;
  v.xwing = {
    ed25519Seed: hex(BOB.seed), epoch: 1, xwingSeed: hex(BOB_PQ_SEED), publicKeyB64: toB64(BOB_PQ.publicKey),
    publicKeySha256: hex(sha256(BOB_PQ.publicKey)), recordText: pqText,
    recordSigB64: toB64(nacl.sign.detached(utf8Encode(pqText), BOB.secretKey)),
  };

  // 7 Session: Alice initiates, hybrid (ML-KEM-768)
  {
    const aEph = boxPair(bytes(32, (i) => i + 40));
    const bEph = boxPair(bytes(32, (i) => i + 90));
    const kemSeed = bytes(64, (i) => i + 7);
    const encRandom = bytes(32, (i) => i + 3);
    const kem = ml_kem768.keygen(kemSeed);
    const enc = ml_kem768.encapsulate(kem.publicKey, encRandom);
    const initNonce = toB64(bytes(16, (i) => i + 1));
    const respNonce = toB64(bytes(16, (i) => i + 101));
    const transcript = (role, from, to, eph, nonce, replyTo, mbx, pq, pqct) => `wasla-kx-v2|${role}|${from}|${to}|${eph}|${NOW}|${nonce}|${replyTo}|${mbx}${pq ? `|pq:${pq}` : ''}${pqct ? `|pqct:${pqct}` : ''}`;
    const init = { v: 2, role: 'init', eph: toB64(aEph.publicKey), ts: NOW, nonce: initNonce, mbx: toB64(ALICE_DK.publicKey), pq: toB64(kem.publicKey) };
    const initText = transcript('init', ALICE.id, BOB.id, init.eph, init.nonce, '', init.mbx, init.pq, '');
    init.sig = toB64(nacl.sign.detached(utf8Encode(initText), ALICE.secretKey));
    const resp = { v: 2, role: 'resp', eph: toB64(bEph.publicKey), ts: NOW, nonce: respNonce, replyTo: initNonce, mbx: toB64(BOB_DK.publicKey), pqct: toB64(enc.cipherText) };
    const respText = transcript('resp', BOB.id, ALICE.id, resp.eph, resp.nonce, initNonce, resp.mbx, '', resp.pqct);
    resp.sig = toB64(nacl.sign.detached(utf8Encode(respText), BOB.secretKey));
    const x = nacl.scalarMult(aEph.secretKey, bEph.publicKey);
    const shared = concatBytes(x, enc.sharedSecret);
    const info = concatBytes(utf8Encode(`wasla-session-v2-pq|${ALICE.id}|${BOB.id}|`), aEph.publicKey, bEph.publicKey);
    const okm = hkdf(sha256, shared, undefined, info, 96);
    const i2r = okm.slice(0, 32);
    const sid = toB64(okm.slice(64, 80));
    const mk = hmac(sha256, i2r, new Uint8Array([1]));
    const msgNonce = bytes(24, (i) => i * 2);
    const payload = { type: 'new-message', data: { id: 'm1', text: 'Hello Bob' } };
    const plain = utf8Encode(JSON.stringify({ c: 0, sid, m: payload }));
    const ct = nacl.secretbox(plain, msgNonce, mk);
    v.session = {
      initiator: ALICE.id, responder: BOB.id,
      initiatorEphSecret: hex(aEph.secretKey), responderEphSecret: hex(bEph.secretKey),
      mlkemKeygenSeed: hex(kemSeed), mlkemEncapsRandom: hex(encRandom),
      init, initTranscript: initText, resp, respTranscript: respText,
      x25519Shared: hex(x), mlkemSharedSecret: hex(enc.sharedSecret), hkdfInfo: hex(info), okm: hex(okm),
      chainInitiatorToResponder: hex(i2r), chainResponderToInitiator: hex(okm.slice(32, 64)), sessionId: sid,
      firstMessageKey: hex(mk), nextChainKey: hex(hmac(sha256, i2r, new Uint8Array([2]))),
      firstMessage: { plaintext: hex(plain), envelope: { v: 2, sid, c: 0, n: toB64(msgNonce), ct: toB64(ct) }, payload },
    };
  }

  // 9.1 Sealed pushes, Alice → Bob
  const pushInner = (payload) => {
    const body = JSON.stringify(payload);
    const signed = `wasla-push-v1|${ALICE.id}|${BOB.id}|${NOW}|${body}`;
    const sig = toB64(nacl.sign.detached(utf8Encode(signed), ALICE.secretKey));
    return { signed, plain: utf8Encode(JSON.stringify({ from: ALICE.id, to: BOB.id, ts: NOW, body, sig })) };
  };
  {
    const eph = boxPair(bytes(32, (i) => i + 60));
    const n = bytes(12, (i) => i + 5);
    const payload = { type: 'new-message', data: { id: 'm2', text: 'Sealed v1' } };
    const { signed, plain } = pushInner(payload);
    const shared = nacl.scalarMult(eph.secretKey, BOB_DK.publicKey);
    const salt = concatBytes(eph.publicKey, BOB_DK.publicKey);
    const key = hkdf(sha256, shared, salt, utf8Encode('wasla-push-v1'), 32);
    const c = chacha20poly1305(key, n, eph.publicKey).encrypt(plain);
    v.pushV1 = {
      from: ALICE.id, to: BOB.id, ts: NOW, signedText: signed, plaintext: hex(plain),
      recipientDeliverySecret: hex(BOB_DK.secretKey), ephSecret: hex(eph.secretKey), x25519Shared: hex(shared), hkdfSalt: hex(salt), key: hex(key),
      envelope: { v: 1, e: toB64(eph.publicKey), n: toB64(n), c: toB64(c) }, payload,
    };
  }
  {
    const eph = boxPair(bytes(32, (i) => i + 70));
    const n = bytes(12, (i) => i + 9);
    const encRandom = bytes(64, (i) => i * 7 + 1);
    const made = xwing.encapsulate(BOB_PQ.publicKey, encRandom);
    const payload = { type: 'new-message', data: { id: 'm3', text: 'Sealed v3' } };
    const { signed, plain } = pushInner(payload);
    const shared = nacl.scalarMult(eph.secretKey, BOB_DK.publicKey);
    const salt = concatBytes(eph.publicKey, BOB_DK.publicKey, sha256(made.cipherText));
    const key = hkdf(sha256, concatBytes(shared, made.sharedSecret), salt, utf8Encode('wasla-push-v3'), 32);
    const c = chacha20poly1305(key, n, eph.publicKey).encrypt(plain);
    v.pushV3 = {
      from: ALICE.id, to: BOB.id, ts: NOW, signedText: signed, plaintext: hex(plain),
      recipientDeliverySecret: hex(BOB_DK.secretKey), recipientXwingSeed: hex(BOB_PQ_SEED), ephSecret: hex(eph.secretKey),
      xwingEncapsRandom: hex(encRandom), xwingEncapsRandomNote: '64 bytes passed as the randomness of @noble/post-quantum 0.7.1 ml_kem768_x25519.encapsulate',
      x25519Shared: hex(shared), xwingSharedSecret: hex(made.sharedSecret), hkdfSalt: hex(salt), key: hex(key),
      envelope: { v: 3, e: toB64(eph.publicKey), q: toB64(made.cipherText), n: toB64(n), c: toB64(c) }, payload,
    };
  }

  // 9.2 Delivery-key receipts, Bob → Alice (one-to-one and group)
  const receipt = (label, inner, n) => {
    const info = utf8Encode(`${label}|${BOB.id}|${ALICE.id}`);
    const shared = nacl.scalarMult(BOB_DK.secretKey, ALICE_DK.publicKey);
    const key = hkdf(sha256, shared, utf8Encode(label), info, 32);
    const plain = utf8Encode(JSON.stringify(inner));
    return {
      label, info: new TextDecoder().decode(info), x25519Shared: hex(shared), key: hex(key), plaintext: hex(plain),
      note: { kind: 'ack2', v: 1, boxes: [{ n: toB64(n), c: toB64(chacha20poly1305(key, n, info).encrypt(plain)) }] },
    };
  };
  v.receipt = { from: BOB.id, to: ALICE.id, ids: ['m2', 'm3'], ...receipt('wasla-receipt-v1', { ids: ['m2', 'm3'], ts: NOW }, bytes(12, (i) => i + 20)) };
  v.groupReceipt = { from: BOB.id, to: ALICE.id, g: 'grp-test', ids: ['g1'], ...receipt('wasla-group-receipt-v1', { g: 'grp-test', ids: ['g1'], ts: NOW }, bytes(12, (i) => i + 30)) };

  // 9.3 Protocol 2: item 0 with two files: testFile(65600) (two pieces) and testFile(100) (one piece)
  {
    const key = bytes(32, (i) => i + 150);
    const files = [testFile(65600), testFile(100)];
    const prefix = 'data:application/octet-stream;base64,';
    const info = {
      v: 2, key: toB64(key),
      parts: files.map((f, p) => ({ path: ['data', p === 0 ? 'file' : 'thumb'], prefix, size: f.length, n: Math.max(1, Math.ceil(f.length / 65536)), h: toB64(sha256(f)) })),
    };
    const pieces = piecesFor(key, 0, files);
    v.fileStream = {
      key: hex(key), files: ['testFile(65600)', 'testFile(100)'], wf2: info,
      pieces: pieces.map((x) => ({ p: x.p, seq: x.seq, header: hex(x.header), nonce: hex(x.nonce), bytes: x.frame.length, sha256: hex(sha256(x.frame)) })),
      lastPieceB64: toB64(pieces[pieces.length - 1].frame),
    };
  }

  // 9.4 Vault object, format 3, built from the formulas (Alice → Bob)
  {
    const claim = b64url(bytes(32, (i) => i + 33));
    const o = b64url(sha256(utf8Encode(`wasla-vault-o|${claim}`))).slice(0, 22);
    const s = bytes(32, (i) => i * 11 + 5);
    const secret = b64url(s);
    const fileKey = bytes(32, (i) => i + 66);
    const fileBytes = testFile(24600); // 32,800 base64 characters: big enough to be taken out (≥ 32,768)
    const payload = { type: 'new-message', data: { id: 'm4', kind: 'file', file: `data:application/octet-stream;base64,${toB64(fileBytes)}` } };
    const gcmSeal = (nonce, plainBytes) => toB64(concatBytes(nonce, gcm(fileKey, nonce).encrypt(plainBytes)));
    const fileNonce = bytes(12, (i) => i + 1);
    const sealedFile = gcmSeal(fileNonce, fileBytes);
    const shaHex = (text) => hex(sha256(utf8Encode(text)));
    const h = shaHex([shaHex(sealedFile)].join(','));
    const m = JSON.stringify({ p: { type: 'new-message', data: { id: 'm4', kind: 'file', file: null } }, f: [{ path: ['data', 'file'], prefix: 'data:application/octet-stream;base64,' }] });
    const encRandom = bytes(64, (i) => i * 3 + 2);
    const made = xwing.encapsulate(BOB_PQ.publicKey, encRandom);
    const wrapKey = hkdf(sha256, concatBytes(made.sharedSecret, s), utf8Encode('wasla-vault-salt-v3'), utf8Encode(`wasla-vault-v3|${o}|${BOB.id}`), 32);
    const w = toB64(chacha20poly1305(wrapKey, new Uint8Array(12)).encrypt(fileKey));
    const to = [{ e: 1, ct: toB64(made.cipherText), w }];
    const signedText = ['wasla-vault-v3', o, ALICE.id, NOW, h, shaHex(m), to.map((x) => `${x.e}:${x.ct}:${x.w}`).join(',')].join('|');
    const sig = toB64(nacl.sign.detached(utf8Encode(signedText), ALICE.secretKey));
    const itemNonce = bytes(12, (i) => i + 2);
    const sealedItem = gcmSeal(itemNonce, utf8Encode(JSON.stringify({ m, from: ALICE.id, sig })));
    const head = JSON.stringify({ v: 3, o, ts: NOW, h, to });
    v.vault = {
      from: ALICE.id, to: BOB.id, ts: NOW, claim, o, secret, file: 'testFile(24600)', payloadSha256: hex(sha256(utf8Encode(JSON.stringify(payload)))),
      fileKey: hex(fileKey), fileNonce: hex(fileNonce), itemNonce: hex(itemNonce), h, m, hm: shaHex(m),
      xwingEncapsRandom: hex(encRandom), xwingSharedSecret: hex(made.sharedSecret), wrapKey: hex(wrapKey), signedText,
      objectText: ['WV2', sealedFile, sealedItem, head].join('\n'),
    };
  }

  // 6.1 Contact request from Alice to Bob, name sealed
  {
    const eph = boxPair(bytes(32, (i) => i + 120));
    const nonce = bytes(24, (i) => i + 77);
    const name = 'Alice';
    const padded = new Uint8Array(448);
    const nb = utf8Encode(name);
    padded[0] = nb.length >> 8; padded[1] = nb.length & 255; padded.set(nb, 2);
    const bobX = nacl.box.keyPair.fromSecretKey(edSecretX(BOB.secretKey)).publicKey;
    const box = nacl.box(padded, nonce, bobX, eph.secretKey);
    const sealedName = toB64(concatBytes(eph.publicKey, nonce, box));
    const text = `wasla-contact-v2|contact-request|${ALICE.id}|${BOB.id}|${sealedName}|${NOW}|0`;
    v.contactRequest = {
      kind: 'contact-request', from: ALICE.id, to: BOB.id, name, recipientX25519Public: hex(bobX), ephSecret: hex(eph.secretKey), nonce: hex(nonce),
      data: { v: 2, sealedName, ts: NOW, accepted: false, sig: toB64(nacl.sign.detached(utf8Encode(text), ALICE.secretKey)) }, signedText: text,
    };
  }

  // 6.2 Invite proof
  {
    const secret = b64url(bytes(18, (i) => i + 9));
    v.inviteProof = { secret, from: ALICE.id, to: BOB.id, proofB64: toB64(hmac(sha256, utf8Encode(secret), utf8Encode(`wasla-invite-v1|${ALICE.id}|${BOB.id}`))) };
  }

  // 10.2 Group ID and keys (regression: produced by the code)
  {
    const salt = 'salt-test-0001';
    const ck = creatorKeys(ALICE.secretKey, salt);
    const g = rules.groupIdFor(ck.mk, salt);
    const mk = memberKeys(BOB.secretKey, g, 'ik-test');
    v.group = { creatorSeed: hex(ALICE.seed), salt, creatorMk: ck.mk, creatorBk: ck.bk, groupId: g, memberSeed: hex(BOB.seed), inviteKey: 'ik-test', memberMk: mk.mk, memberBk: mk.bk };
  }

  // 12.3 / 12.5 Backup and transfer keys
  {
    const okm = hkdf(sha256, bip39Seed, utf8Encode('wasla-backup-salt-v1'), utf8Encode('wasla-backup-v1'), 64);
    const encKey = okm.slice(0, 32);
    const nameKey = okm.slice(32, 64);
    v.backup = {
      bip39Seed: hex(bip39Seed), encKey: hex(encKey), nameKey: hex(nameKey),
      manifestFileName: `wasla-${hex(hmac(sha256, nameKey, utf8Encode('wasla-backup-name|manifest')).slice(0, 16))}`,
      mediaKey: hex(hkdf(sha256, encKey, utf8Encode('wasla-backup-media-salt-v2'), utf8Encode('wasla-backup-media-v2'), 32)),
    };
    const secret = bytes(32, (i) => 255 - i);
    const keys = hkdf(sha256, secret, utf8Encode('wasla-transfer-salt-v1'), utf8Encode('wasla-transfer-v1'), 64);
    const b = hkdf(sha256, secret, utf8Encode('wasla-transfer-salt-v1'), utf8Encode('wasla-transfer-check-v1'), 4);
    const d = String((((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3]) % 1000000).padStart(6, '0');
    v.transfer = {
      secret: hex(secret), signalKey: hex(keys.slice(0, 32)), dataKey: hex(keys.slice(32, 64)),
      mediaKey: hex(hkdf(sha256, secret, utf8Encode('wasla-transfer-salt-v1'), utf8Encode('wasla-transfer-media-v2'), 32)),
      checkBytes: hex(b), checkCode: `${d.slice(0, 3)} ${d.slice(3)}`,
    };
  }
  return v;
}

// ─── Checks ──────────────────────────────────────────────────────────────────

let V;
beforeAll(() => {
  if (MAKE) {
    fs.mkdirSync(path.dirname(FILE), { recursive: true });
    fs.writeFileSync(FILE, JSON.stringify(makeVectors(), null, 2) + '\n');
  }
  V = JSON.parse(fs.readFileSync(FILE, 'utf8'));
});

const bobDk = () => boxPair(u8(V.pushV1.recipientDeliverySecret));
const openForBob = (envelope, extra = {}) => openPush({ envelope, myId: BOB.id, mySecretKey: bobDk().secretKey, myPublicKey: bobDk().publicKey, now: NOW, ...extra });

test('the formulas still give exactly the stored vectors', () => {
  expect(makeVectors()).toEqual(V);
});

test('4.1-4.3: 12 words → identity → Wasla ID, and the relay sign-in', () => {
  expect(V.identity.bip39Seed.startsWith('5eb00bbddcf069084889a8ab9155568165f5c453')).toBe(true); // the well-known BIP-39 value
  expect(hex(mnemonicToSeedSync(V.identity.mnemonic).slice(0, 32))).toBe(V.identity.ed25519Seed);
  expect(isValidPeerId(V.identity.waslaId)).toBe(true);
  expect(nacl.sign.detached.verify(utf8Encode(V.relayAuth.text), fromB64(V.relayAuth.sigB64), fromB64(V.relayAuth.waslaId))).toBe(true);
});

test('4.4: safety number, whichever side computes it', () => {
  expect(computeSafetyNumber(V.safetyNumber.idB, V.safetyNumber.idA).join(' ')).toBe(V.safetyNumber.digits);
  expect(V.safetyNumber.digits.split(' ')).toHaveLength(12);
});

test('5.1 / 5.2: published keys', () => {
  expect(verifyDeliveryKey(V.deliveryKey.waslaId, { key: V.deliveryKey.keyB64, ts: V.deliveryKey.ts, sig: V.deliveryKey.sigB64 })).toBe(true);
  expect(verifyDeliveryKey(ALICE.id, { key: V.deliveryKey.keyB64, ts: V.deliveryKey.ts, sig: V.deliveryKey.sigB64 })).toBe(false);
  expect(signDeliveryKey({ id: BOB.id, key: V.deliveryKey.keyB64, ts: NOW, signingSecretKey: BOB.secretKey }).sig).toBe(V.deliveryKey.sigB64);
  expect(hex(pqSeedFrom(BOB.secretKey))).toBe(V.xwing.xwingSeed);
  expect(toB64(pqKeyPairFromSeed(u8(V.xwing.xwingSeed)).publicKey)).toBe(V.xwing.publicKeyB64);
  expect(pqKeyText(BOB.id, 1, V.xwing.publicKeyB64, NOW, true)).toBe(V.xwing.recordText);
  // The record's signature, checked by its owner's Wasla ID (the app's verifier isn't published).
  expect(nacl.sign.detached.verify(utf8Encode(V.xwing.recordText), fromB64(V.xwing.recordSigB64), fromB64(BOB.id))).toBe(true);
});

test('7: the handshake verifies, and the session opens its first message', () => {
  const s = V.session;
  expect(Array.from(verifyHandshake(s.init, { from: s.initiator, to: s.responder, expectedRole: 'init', now: NOW }))).toEqual(Array.from(fromB64(s.init.eph)));
  verifyHandshake(s.resp, { from: s.responder, to: s.initiator, expectedRole: 'resp', expectedReplyTo: s.init.nonce, now: NOW });
  expect(() => verifyHandshake(s.init, { from: s.responder, to: s.initiator, expectedRole: 'init', now: NOW })).toThrow();
  expect(() => verifyHandshake({ ...s.resp, pqct: undefined }, { from: s.responder, to: s.initiator, expectedRole: 'resp', expectedReplyTo: s.init.nonce, now: NOW })).toThrow();
  const bEph = boxPair(u8(s.responderEphSecret));
  const session = new SecureSession({
    role: 'responder', myEphSecret: bEph.secretKey, myEphPublic: bEph.publicKey, theirEphPublic: fromB64(s.init.eph),
    initiatorId: s.initiator, responderId: s.responder, pqShared: u8(s.mlkemSharedSecret),
  });
  expect(session.id).toBe(s.sessionId);
  expect(session.decrypt(s.firstMessage.envelope)).toEqual(s.firstMessage.payload);
  expect(() => session.decrypt(s.firstMessage.envelope)).toThrow(); // a replay
  const kem = ml_kem768.keygen(u8(s.mlkemKeygenSeed));
  expect(hex(ml_kem768.decapsulate(fromB64(s.resp.pqct), kem.secretKey))).toBe(s.mlkemSharedSecret);
});

test('9.1: sealed pushes v1 and v3 open with the real code', () => {
  expect(openForBob(V.pushV1.envelope)).toEqual({ from: V.pushV1.from, ts: V.pushV1.ts, payload: V.pushV1.payload });
  const pqShared = decapsulate(V.pushV3.envelope.q, u8(V.pushV3.recipientXwingSeed));
  expect(hex(pqShared)).toBe(V.pushV3.xwingSharedSecret);
  expect(openForBob(V.pushV3.envelope, { pqShared })).toEqual({ from: V.pushV3.from, ts: V.pushV3.ts, payload: V.pushV3.payload });
});

test('9.1: what must be refused', () => {
  const code = (fn) => { try { fn(); return 'opened'; } catch (e) { return e.code; } };
  expect(code(() => openForBob({ ...V.pushV1.envelope, v: 2 }))).toBe('BAD_VERSION');
  expect(code(() => openForBob(V.pushV1.envelope, { myId: ALICE.id }))).toBe('WRONG_RECIPIENT');
  expect(code(() => openForBob(V.pushV1.envelope, { now: NOW + 31 * 24 * 3600 * 1000 }))).toBe('STALE');
  const c = fromB64(V.pushV1.envelope.c); c[5] ^= 1;
  expect(code(() => openForBob({ ...V.pushV1.envelope, c: toB64(c) }))).toBe('TAMPERED');
  expect(code(() => openForBob(V.pushV3.envelope))).toBe('NO_PQ');
});

test('9.2: delivery-key receipts, one-to-one and group; never one as the other, never reflected', () => {
  const args = (r, extra = {}) => ({ body: r.note, from: r.from, to: r.to, mySecretKeys: [ALICE_DK.secretKey], theirPublicKey: BOB_DK.publicKey, now: NOW, ...extra });
  expect(openDeliveryReceipt(args(V.receipt))).toEqual(V.receipt.ids);
  expect(openGroupDeliveryReceipt(args(V.groupReceipt))).toEqual({ g: V.groupReceipt.g, ids: V.groupReceipt.ids });
  expect(openGroupDeliveryReceipt(args(V.receipt))).toBeNull();
  expect(openDeliveryReceipt(args(V.groupReceipt))).toBeNull();
  expect(openDeliveryReceipt(args(V.receipt, { from: ALICE.id, to: BOB.id }))).toBeNull(); // turned around
  expect(openDeliveryReceipt(args(V.receipt, { now: NOW + 8 * 24 * 3600 * 1000 }))).toBeNull();
});

test('9.3: protocol-2 pieces open to the files; a moved piece does not', () => {
  const f = V.fileStream;
  const key = u8(f.key);
  const files = [testFile(65600), testFile(100)];
  const built = piecesFor(key, 0, files);
  expect(built.map((x) => hex(sha256(x.frame)))).toEqual(f.pieces.map((x) => x.sha256));
  expect(toB64(built[built.length - 1].frame)).toBe(f.lastPieceB64);
  const parsed = built.map((x) => parsePiece(x.frame));
  const byPart = [[parsed[0], parsed[1]], [parsed[2]]];
  const prefix = f.wf2.parts[0].prefix;
  expect(openFiles(f.wf2, byPart)).toEqual(files.map((file) => prefix + toB64(file)));
  // The second piece of file 0 relabelled as piece 0: its header no longer matches its nonce and AAD.
  const moved = built[1].frame.slice();
  moved[7] = 0; moved[8] = 0;
  expect(openFiles(f.wf2, [[parsePiece(moved), parsed[1]], [parsed[2]]])).toBeNull();
  // What splitMedia takes out of an item is exactly what the spec says.
  const { files: taken } = splitMedia({ data: { file: prefix + toB64(testFile(24600)), small: prefix + 'AAAA' } });
  expect(taken.map((t) => t.path)).toEqual([['data', 'file']]);
});

test('9.4: the vault object (format 3), built from the formulas, opens only with its secret', async () => {
  const x = V.vault;
  const seedFor = async (epoch) => (epoch === 1 ? BOB_PQ_SEED : null);
  const head = readVaultHead(x.objectText).head;
  expect(head).toMatchObject({ v: 3, o: x.o, ts: NOW, h: x.h });
  expect(JSON.stringify(head)).not.toContain(x.from);
  expect(JSON.stringify(head)).not.toContain(x.to);
  const opened = await openVaultObject(x.objectText, { me: x.to, seedFor, expect: { o: x.o, from: x.from }, hint: 0, secret: x.secret });
  expect(hex(sha256(utf8Encode(JSON.stringify(opened.payload))))).toBe(x.payloadSha256);
  expect(opened.from).toBe(x.from);
  await expect(openVaultObject(x.objectText, { me: x.to, seedFor, expect: { o: x.o }, secret: null })).rejects.toThrow('VAULT_NO_SECRET');
  const wrong = b64url(bytes(32, (i) => i));
  await expect(openVaultObject(x.objectText, { me: x.to, seedFor, expect: { o: x.o }, secret: wrong })).rejects.toThrow('VAULT_NOT_FOR_US');
  await expect(openVaultObject(x.objectText, { me: x.to, seedFor, expect: { o: x.o, from: BOB.id }, secret: x.secret })).rejects.toThrow('VAULT_WRONG_SENDER');
});

test('6.1 / 6.2: the contact request opens to its name; a changed kind does not verify', () => {
  const c = V.contactRequest;
  const opened = openContactMessage({ kind: c.kind, from: c.from, to: c.to, data: c.data, mySigningSecretKey: BOB.secretKey, now: NOW });
  expect(opened.name).toBe(c.name);
  expect(openContactMessage({ kind: 'contact-response', from: c.from, to: c.to, data: c.data, mySigningSecretKey: BOB.secretKey, now: NOW })).toBeNull();
  expect(hex(nacl.box.keyPair.fromSecretKey(edSecretX(BOB.secretKey)).publicKey)).toBe(c.recipientX25519Public);
  expect(V.inviteProof.proofB64).toHaveLength(44);
});

test('10.2: group ID and member keys', () => {
  const g = V.group;
  expect(rules.groupIdFor(g.creatorMk, g.salt)).toBe(g.groupId);
  expect(memberKeys(BOB.secretKey, g.groupId, g.inviteKey).mk).toBe(g.memberMk);
});
