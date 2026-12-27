/**
 * The iPhone extension's "received" note, proven with the two phones'
 * delivery keys (it never holds the identity key). Only the contact can make
 * one; it can't be turned around, redirected or read by the relay; key
 * rotation on either side is handled.
 */
import nacl from 'tweetnacl';
import {
  sealDeliveryReceipt, openDeliveryReceipt, sealGroupDeliveryReceipt, openGroupDeliveryReceipt, readKeyReceipt,
} from '../src/crypto/DeliveryReceipt';
import { toB64 } from '../src/crypto/encoding';

jest.setTimeout(20000);

const id = () => toB64(nacl.sign.keyPair().publicKey);
const A = id(); // sent the message, gets the receipt
const B = id(); // the iPhone that received it
const aKey = nacl.box.keyPair(); // A's delivery key
const bKey = nacl.box.keyPair(); // B's delivery key

const seal = (opts = {}) => sealDeliveryReceipt({
  ids: ['m1'], from: B, to: A, mySecretKeys: [bKey.secretKey], theirPublicKey: aKey.publicKey, ...opts,
});
const open = (body, opts = {}) => openDeliveryReceipt({
  body, from: B, to: A, mySecretKeys: [aKey.secretKey], theirPublicKey: bKey.publicKey, ...opts,
});

describe('DeliveryReceipt', () => {
  it('A opens what B sealed', () => {
    expect(open(seal())).toEqual(['m1']);
  });

  it('the relay sees no message IDs', () => {
    expect(JSON.stringify(seal({ ids: ['secret-message-id'] }))).not.toContain('secret-message-id');
  });

  it('nobody else can make one: a third key fails', () => {
    const stranger = nacl.box.keyPair();
    expect(open(seal({ mySecretKeys: [stranger.secretKey] }))).toBeNull();
  });

  it('it can’t be passed off as coming from someone else, or turned around', () => {
    const body = seal();
    const C = id();
    expect(open(body, { from: C })).toBeNull(); // the relay claims C sent it
    expect(open(body, { from: A, to: B })).toBeNull(); // reversed
  });

  it('a tampered box fails', () => {
    const body = seal();
    const bytes = Buffer.from(body.boxes[0].c, 'base64');
    bytes[0] ^= 1;
    body.boxes[0].c = bytes.toString('base64');
    expect(open(body)).toBeNull();
  });

  it('key rotation: B’s old and new keys each get a box; A tries its retired keys too', () => {
    const bNew = nacl.box.keyPair();
    const aNew = nacl.box.keyPair();
    // B rotated (A still knows B's old key); A rotated (B still has A's old one).
    const body = sealDeliveryReceipt({ ids: ['m2'], from: B, to: A, mySecretKeys: [bNew.secretKey, bKey.secretKey], theirPublicKey: aKey.publicKey });
    expect(body.boxes).toHaveLength(2);
    expect(open(body, { mySecretKeys: [aNew.secretKey, aKey.secretKey] })).toEqual(['m2']);
  });

  it('too old, or from the future, is refused', () => {
    const now = Date.now();
    expect(open(seal({ now: now - 8 * 24 * 3600 * 1000 }), { now })).toBeNull();
    expect(open(seal({ now: now + 10 * 60 * 1000 }), { now })).toBeNull();
  });

  it('malformed notes are refused without throwing', () => {
    expect(open(null)).toBeNull();
    expect(open({ v: 1, boxes: [{ n: '!!', c: '??' }] })).toBeNull();
    expect(open({ v: 2, boxes: [] })).toBeNull();
  });

});

describe('the same for a group’s messages', () => {
  const G = 'groupIdOnlyInside000000';
  const sealG = (opts = {}) => sealGroupDeliveryReceipt({
    g: G, ids: ['m1', 'm2'], from: B, to: A, mySecretKeys: [bKey.secretKey], theirPublicKey: aKey.publicKey, ...opts,
  });
  const openG = (body, opts = {}) => openGroupDeliveryReceipt({
    body, from: B, to: A, mySecretKeys: [aKey.secretKey], theirPublicKey: bKey.publicKey, ...opts,
  });

  it('opens to the group and the message IDs', () => {
    expect(openG(sealG())).toEqual({ g: G, ids: ['m1', 'm2'] });
  });

  it('outside it looks like any other: no group, no IDs, the same shape', () => {
    const body = sealG();
    expect(JSON.stringify(body)).not.toContain(G);
    expect(Object.keys(body)).toEqual(Object.keys(seal()));
    expect([body.kind, body.v]).toEqual(['ack2', 1]);
  });

  it('a note of one kind never opens as the other', () => {
    expect(open(sealG())).toBeNull();
    expect(openG(seal())).toBeNull();
  });

  it('nobody else can make one, it can’t be turned around, and an old one is refused', () => {
    expect(openG(sealG({ mySecretKeys: [nacl.box.keyPair().secretKey] }))).toBeNull();
    expect(openG(sealG(), { from: A, to: B })).toBeNull();
    expect(openG(sealG({ now: Date.now() - 8 * 24 * 60 * 60 * 1000 }))).toBeNull();
  });

  it('a missing or oversized group ID is refused', () => {
    expect(openG(sealG({ g: undefined }))).toBeNull();
    expect(openG(sealG({ g: 'x'.repeat(65) }))).toBeNull();
  });
});

describe('readKeyReceipt: which of the two it is, and what to do with it', () => {
  const note = (body) => ({ body, from: B, to: A, mySecretKeys: [aKey.secretKey] });
  const direct = sealDeliveryReceipt({ ids: ['m1'], from: B, to: A, mySecretKeys: [bKey.secretKey], theirPublicKey: aKey.publicKey });
  const group = sealGroupDeliveryReceipt({ g: 'g1', ids: ['m2'], from: B, to: A, mySecretKeys: [bKey.secretKey], theirPublicKey: aKey.publicKey });
  const chat = { mailboxKey: toB64(bKey.publicKey) };
  const key = toB64(bKey.publicKey);

  it('a contact’s one-to-one note is applied', () => {
    expect(readKeyReceipt(note(direct), { chat, direct: true, groupKeys: [] })).toEqual({ verdict: 'applied', ids: ['m1'] });
  });

  it('a group note is applied with its group, contact or not', () => {
    expect(readKeyReceipt(note(group), { chat, direct: true, groupKeys: [key] })).toEqual({ verdict: 'applied', ids: ['m2'], g: 'g1' });
    expect(readKeyReceipt(note(group), { chat: null, direct: false, groupKeys: [key] })).toEqual({ verdict: 'applied', ids: ['m2'], g: 'g1' });
  });

  it('a one-to-one note from someone blocked who shares a group is dropped, not kept for later', () => {
    expect(readKeyReceipt(note(direct), { chat, direct: false, groupKeys: [key] })).toEqual({ verdict: 'unreadable' });
  });

  it('a note no key opens waits: their newer key may open it', () => {
    const other = toB64(nacl.box.keyPair().publicKey);
    expect(readKeyReceipt(note(group), { chat: { mailboxKey: other }, direct: true, groupKeys: [other] })).toEqual({ verdict: 'retry' });
  });
});
