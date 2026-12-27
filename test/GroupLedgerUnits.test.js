/**
 * The group ledger's phone side (src/crypto/GroupLedger) without a relay: cards, member keys,
 * private parts, and a small group made, joined and shrunk entirely on the phone's own rules.
 * (The app also runs these against the relay's ledger code, which is not published here.)
 */
import nacl from 'tweetnacl';
import {
  rules, buildCreate, buildInvite, buildJoin, buildRemove, memberKeys, signCard, verifyCard, readLedger,
  sealPrivate, openPrivate, isSalt, newSalt,
} from '../src/crypto/GroupLedger';
import { toB64, fromB64 } from '../src/crypto/encoding';

function person(name) {
  const sign = nacl.sign.keyPair();
  const box = nacl.box.keyPair();
  return { name, id: toB64(sign.publicKey), secretKey: sign.secretKey, dk: toB64(box.publicKey) };
}

describe('cards and keys', () => {
  test('a card is signed as a list of fields: a name with | in it can not be read back as another name or key', () => {
    const bob = person('Bob');
    const g = 'AAAAAAAAAAAAAAAAAAAAAA';
    const keys = memberKeys(bob.secretKey, g, 'invite-key-1');
    const card = signCard({ groupId: g, id: bob.id, mk: keys.mk, bk: keys.bk, name: 'A|B', deliveryKey: bob.dk, identitySecretKey: bob.secretKey });
    expect(verifyCard(card, g)).toBe(true);
    expect(verifyCard(card, 'BBBBBBBBBBBBBBBBBBBBBB')).toBe(false);
    expect(verifyCard({ ...card, name: 'A', dk: 'B|' + card.dk }, g)).toBe(false);
    expect(verifyCard({ ...card, ik: '|A', name: 'B' }, g)).toBe(false);
    expect(verifyCard({ ...card, name: 'A' }, g)).toBe(false);
    const sloppy = (fields) => signCard({ groupId: g, id: bob.id, mk: keys.mk, bk: keys.bk, deliveryKey: bob.dk, identitySecretKey: bob.secretKey, ...fields });
    expect(verifyCard(sloppy({ deliveryKey: 'not a key' }), g)).toBe(false);
    expect(verifyCard(sloppy({ ik: 'not a key' }), g)).toBe(false);
    expect(verifyCard(sloppy({ ik: keys.mk }), g)).toBe(true);
    expect(isSalt(newSalt())).toBe(true);
    for (const bad of ['', 'short', newSalt() + '|X', newSalt().slice(1) + '|', 5, null]) expect(isSalt(bad)).toBe(false);
  });

  test('member keys come from the identity, the group and the invitation: the same again after a restore, new for a new invitation', () => {
    const bob = person('Bob');
    const a = memberKeys(bob.secretKey, 'AAAAAAAAAAAAAAAAAAAAAA', 'invite-key-1');
    const again = memberKeys(bob.secretKey, 'AAAAAAAAAAAAAAAAAAAAAA', 'invite-key-1');
    expect(again.mk).toBe(a.mk);
    expect(again.bk).toBe(a.bk);
    expect(memberKeys(bob.secretKey, 'AAAAAAAAAAAAAAAAAAAAAA', 'invite-key-2').mk).not.toBe(a.mk);
    expect(memberKeys(bob.secretKey, 'BBBBBBBBBBBBBBBBBBBBBB', 'invite-key-1').mk).not.toBe(a.mk);
    expect(memberKeys(person('X').secretKey, 'AAAAAAAAAAAAAAAAAAAAAA', 'invite-key-1').mk).not.toBe(a.mk);
    expect(a.mk).not.toBe(bob.id);
  });

  test('private parts are padded, and only the right key opens them', () => {
    const gk = toB64(nacl.randomBytes(32));
    const short = sealPrivate({ id: 'a' }, gk);
    const longer = sealPrivate({ id: 'a'.repeat(60) }, gk);
    expect(short.enc.c.length).toBe(longer.enc.c.length);
    expect(openPrivate(short.enc, [toB64(nacl.randomBytes(32))])).toBeNull();
    expect(openPrivate(short.enc, [toB64(nacl.randomBytes(32)), gk])).toEqual({ id: 'a' });
    expect(openPrivate({ c: 'AAAA' }, [gk])).toBeNull();
  });
});

describe('a group on the phone rules alone', () => {
  function group() {
    const alice = person('Alice');
    const made = buildCreate({ identitySecretKey: alice.secretKey, id: alice.id, name: 'Family', deliveryKey: alice.dk });
    alice.keys = made.keys;
    alice.gks = { 1: made.gk };
    const g = made.groupId;
    const list = [made.entry];
    const ledger = () => rules.fold(g, list, false);
    const view = (who) => readLedger(g, list, { bkSecrets: [who.keys?.bkSecret, who.invite ? fromB64(who.invite.ibkSecret) : null].filter(Boolean), gks: who.gks || {} });
    const bring = (who) => {
      const gk = view(alice).gks[ledger().epoch];
      const { entry, invite } = buildInvite({ state: ledger(), keys: alice.keys, gk, inviteeId: who.id });
      list.push(entry);
      // What travels sealed to the invitee: the one-time keys and the current group key.
      who.invite = invite;
      who.gks = { [ledger().epoch]: gk };
      const keys = memberKeys(who.secretKey, g, invite.ik);
      const card = signCard({ groupId: g, id: who.id, mk: keys.mk, bk: keys.bk, ik: invite.ik, deliveryKey: who.dk, identitySecretKey: who.secretKey });
      list.push(buildJoin({ state: ledger(), invite, keys, gk, card }));
      who.keys = keys;
      who.gks = view(who).gks;
    };
    return { alice, g, list, ledger, view, bring };
  }

  test('create, invite, join: both read the same people, and no Wasla ID is in the open entries', () => {
    const w = group();
    const bob = person('Bob');
    w.bring(bob);
    expect(w.view(w.alice).state.members.sort()).toEqual([w.alice.id, bob.id].sort());
    expect(w.view(bob).state.members.sort()).toEqual([w.alice.id, bob.id].sort());
    const open = JSON.stringify(w.list.map(({ enc, ...rest }) => rest));
    expect(open).not.toContain(w.alice.id);
    expect(open).not.toContain(bob.id);
  });

  test('a removed member gets no new group key', () => {
    const w = group();
    const bob = person('Bob');
    const carol = person('Carol');
    w.bring(bob);
    w.bring(carol);
    const v = w.view(w.alice);
    const built = buildRemove({ state: w.ledger(), keys: w.alice.keys, prevGk: v.gks[v.ledger.epoch], who: v.state.keyOf[bob.id] });
    w.list.push(built.entry);
    const epoch = w.ledger().epoch;
    expect(epoch).toBe(2);
    expect(w.view(carol).gks[epoch]).toBeTruthy();
    expect(w.view(bob).gks[epoch]).toBeUndefined();
    expect(w.view(carol).state.members).not.toContain(bob.id);
  });
});
