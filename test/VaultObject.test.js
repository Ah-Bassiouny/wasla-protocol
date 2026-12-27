/**
 * A stored object (src/crypto/VaultObject): every recipient opens it
 * with the key their words give them, nobody else does, and nothing in it can be altered,
 * swapped or passed off as someone else's.
 */
import nacl from 'tweetnacl';
import { buildVaultObject, openVaultObject, readVaultHead } from '../src/crypto/VaultObject';
import { pqSeedFrom, pqKeyPairFromSeed, PQ_EPOCH } from '../src/crypto/PqKeys';
import { toB64 } from '../src/crypto/encoding';
import { _useJsForTests } from '../src/media/MediaCipher';

_useJsForTests(true);

function person(n) {
  const kp = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(n));
  const seed = pqSeedFrom(kp.secretKey);
  return {
    id: toB64(kp.publicKey), secretKey: kp.secretKey, seed,
    card: { id: toB64(kp.publicKey), epoch: PQ_EPOCH, pk: toB64(pqKeyPairFromSeed(seed).publicKey) },
  };
}
const A = person(1); const B = person(2); const C = person(3); const D = person(4);
const photo = `data:image/jpeg;base64,${toB64(nacl.randomBytes(80 * 1024))}`;
const payload = { type: 'new-message', data: { id: 'm1', text: 'meet at the old café', kind: 'image', media: photo } };
const O = 'AbCdEfGhIjKlMnOpQrStUv';

const openAs = (p, text, expect = { o: O, from: A.id }) => openVaultObject(text, { me: p.id, seedFor: (e) => (e === PQ_EPOCH ? p.seed : null), expect });

test('each recipient gets the message back with its photo in place', async () => {
  const { text, size } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card, C.card] });
  expect(size).toBe(text.length);
  for (const p of [B, C]) {
    const out = await openAs(p, text);
    expect(out.payload).toEqual(payload);
    expect(out.from).toBe(A.id);
  }
});

test('someone not listed, or without the key, opens nothing', async () => {
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card] });
  await expect(openAs(D, text)).rejects.toThrow('VAULT_NOT_FOR_US');
  await expect(openVaultObject(text, { me: B.id, seedFor: () => C.seed, expect: { o: O, from: A.id } })).rejects.toThrow('VAULT_NOT_FOR_US');
  await expect(openVaultObject(text, { me: B.id, seedFor: () => null, expect: { o: O } })).rejects.toThrow('VAULT_NO_KEY');
});

test('nothing in the clear names anyone: not the sender, not a recipient, not the words', async () => {
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card, C.card] });
  for (const id of [A.id, B.id, C.id]) expect(text).not.toContain(id);
  expect(text).not.toContain('old café');
  const { head } = readVaultHead(text);
  expect(Object.keys(head).sort()).toEqual(['h', 'o', 'to', 'ts', 'v']);
  for (const x of head.to) expect(Object.keys(x).sort()).toEqual(['ct', 'e', 'w']);
});

test('the position the push gave is tried first; without it, every wrap is tried', async () => {
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card, C.card, D.card] });
  const at = (p, hint) => openVaultObject(text, { me: p.id, seedFor: (e) => (e === PQ_EPOCH ? p.seed : null), expect: { o: O, from: A.id }, hint });
  expect((await at(D, 2)).from).toBe(A.id);
  expect((await at(D, null)).from).toBe(A.id);
  expect((await at(D, 0)).from).toBe(A.id); // a wrong hint costs a try, nothing else
});

test('altered, swapped or re-signed objects are refused', async () => {
  const two = { ...payload, data: { ...payload.data, doc: `data:application/pdf;base64,${toB64(nacl.randomBytes(9000))}` } };
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload: two, recipients: [B.card] });
  const lines = text.split('\n');
  expect(lines[0]).toBe('WV2');
  const n = lines.length;
  // A flipped byte in a file part.
  const flipped = [...lines]; flipped[1] = (flipped[1][0] === 'A' ? 'B' : 'A') + flipped[1].slice(1);
  await expect(openAs(B, flipped.join('\n'))).rejects.toThrow('VAULT_ALTERED');
  // The file parts reordered.
  const swapped = [lines[0], lines[2], lines[1], ...lines.slice(3)];
  await expect(openAs(B, swapped.join('\n'))).rejects.toThrow('VAULT_ALTERED');
  // A wrap changed or added (the relay can't add itself): the signature covers them.
  const head = JSON.parse(lines[n - 1]);
  const added = { ...head, to: [...head.to, { ...head.to[0] }] };
  await expect(openAs(B, [...lines.slice(0, n - 1), JSON.stringify(added)].join('\n'))).rejects.toThrow('VAULT_SIGNATURE');
  // Another time in the clear.
  const later = { ...head, ts: head.ts + 1 };
  await expect(openAs(B, [...lines.slice(0, n - 1), JSON.stringify(later)].join('\n'))).rejects.toThrow('VAULT_SIGNATURE');
  // The push said A, the object is by D (signed by D).
  const byD = await buildVaultObject({ o: O, from: D.id, secretKey: D.secretKey, payload, recipients: [B.card] });
  await expect(openAs(B, byD.text)).rejects.toThrow('VAULT_WRONG_SENDER');
  // Another object handed out under this one's ID.
  await expect(openAs(B, text, { o: 'zzzzzzzzzzzzzzzzzzzzzz', from: A.id })).rejects.toThrow('VAULT_WRONG_OBJECT');
  // The item part of another object by A put in place of this one's.
  const other = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload: two, recipients: [B.card] });
  const ol = other.text.split('\n');
  await expect(openAs(B, [...lines.slice(0, n - 2), ol[ol.length - 2], lines[n - 1]].join('\n'))).rejects.toThrow('VAULT_ALTERED');
  // Not an object at all, or the old format.
  await expect(openAs(B, 'hello')).rejects.toThrow('VAULT_FORMAT');
  await expect(openAs(B, `WV1\n${lines.slice(1).join('\n')}`)).rejects.toThrow('VAULT_FORMAT');
});

test('a text-only item (a long message) has no file parts', async () => {
  const long = { type: 'new-message', data: { id: 'm2', text: 'ب'.repeat(5000) } };
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload: long, recipients: [B.card] });
  expect(text.split('\n')).toHaveLength(3);
  expect((await openAs(B, text)).payload).toEqual(long);
});

test('a group sends one object for every member', async () => {
  const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card, C.card, D.card] });
  expect(readVaultHead(text).head.to).toHaveLength(3);
  for (const p of [B, C, D]) expect((await openAs(p, text)).payload.data.media).toBe(photo);
});

test('written part by part (sink), the object is byte for byte the whole one, and its size is right', async () => {
  const chunks = [];
  const sink = { append: async (t) => { chunks.push(t); } };
  const out = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload: { ...payload }, recipients: [B.card], sink });
  expect(out.text).toBeUndefined();
  const text = chunks.join('');
  expect(out.size).toBe(text.length);
  expect((await openAs(B, text)).payload).toEqual(payload);
});

describe('format 3: a secret beside the pointer (13 Dec 2026)', () => {
  const { newVaultSecret, vaultSecretBytes } = require('../src/crypto/VaultObject');
  const openWith = (p, text, secret) => openVaultObject(text, { me: p.id, seedFor: (e) => (e === PQ_EPOCH ? p.seed : null), expect: { o: O, from: A.id }, secret });

  it('opens only with its secret: the recipient\'s own key (the 12 words) is not enough; format 2 still opens', async () => {
    const secret = newVaultSecret();
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card, C.card], secret });
    expect(readVaultHead(text).head.v).toBe(3);
    expect(text).not.toContain(secret);
    expect((await openWith(B, text, secret)).payload).toEqual(payload);
    expect((await openWith(C, text, secret)).payload).toEqual(payload);
    await expect(openWith(B, text, null)).rejects.toThrow('VAULT_NO_SECRET');
    await expect(openWith(B, text, newVaultSecret())).rejects.toThrow('VAULT_NOT_FOR_US');
    const old = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card] });
    expect(readVaultHead(old.text).head.v).toBe(2);
    expect((await openWith(B, old.text, null)).payload).toEqual(payload);
    expect(() => vaultSecretBytes('short')).not.toThrow();
    expect(vaultSecretBytes('short')).toBeNull();
  });

  it('the iPhone extension\'s recipe (VaultReader.open) is the same: HKDF(X-Wing secret + s), v3 labels', async () => {
      const crypto = require('crypto');
      const { decapsulate } = require('../src/crypto/PqKeys');
    const secret = newVaultSecret();
    const { text } = await buildVaultObject({ o: O, from: A.id, secretKey: A.secretKey, payload, recipients: [B.card], secret });
    const { head } = readVaultHead(text);
    const ss = Buffer.from(decapsulate(head.to[0].ct, B.seed));
    const sec = Buffer.from(secret.replace(/-/g, '+').replace(/_/g, '/') + '=', 'base64');
    const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ss, sec]), Buffer.from('wasla-vault-salt-v3'), Buffer.from(`wasla-vault-v3|${O}|${B.id}`), 32));
    const w = Buffer.from(head.to[0].w, 'base64');
    const d = crypto.createDecipheriv('chacha20-poly1305', key, Buffer.alloc(12), { authTagLength: 16 });
    d.setAuthTag(w.subarray(32));
    expect(Buffer.concat([d.update(w.subarray(0, 32)), d.final()]).length).toBe(32);
  });
});
