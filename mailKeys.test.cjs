'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { configureMailKeys, mailboxKeys } = require('./mailKeys.cjs');

configureMailKeys(Buffer.alloc(32, 7));
const ISS = 'https://cognito-idp.us-east-2.amazonaws.com/pool', BOX = 'm-' + 'ab'.repeat(16);

test('mailbox keys are re-derived identically for the same account, entry and version', () => {
  const a = mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 1);
  assert.match(a.kem_seed, /^[0-9a-f]{128}$/);
  assert.match(a.owner_seed, /^[0-9a-f]{64}$/);
  assert.deepStrictEqual(mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 1), a);
});

test('another account, tenant, mailbox, version or root seed gets other keys', () => {
  const a = mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 1);
  for (const b of [
    mailboxKeys(ISS, 'sub-2', 'keybox-mail', BOX, 1),
    mailboxKeys(ISS + 'x', 'sub-1', 'keybox-mail', BOX, 1),
    mailboxKeys(ISS, 'sub-1', 'other', BOX, 1),
    mailboxKeys(ISS, 'sub-1', 'keybox-mail', 'm-' + 'cd'.repeat(16), 1),
    mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 2),
  ]) {
    assert.notStrictEqual(b.kem_seed, a.kem_seed);
    assert.notStrictEqual(b.owner_seed, a.owner_seed);
  }
  configureMailKeys(Buffer.alloc(32, 8));
  assert.notStrictEqual(mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 1).kem_seed, a.kem_seed);
  configureMailKeys(Buffer.alloc(32, 7));
});

test('bad requests are refused', () => {
  assert.throws(() => mailboxKeys(ISS, '', 'keybox-mail', BOX, 1));
  assert.throws(() => mailboxKeys(ISS, 'sub-1', 'keybox-mail', 'c-' + 'ab'.repeat(16), 1));
  assert.throws(() => mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 0));
  assert.throws(() => mailboxKeys(ISS, 'sub-1', 'a\nb', BOX, 1));
});

test('cross-implementation vector', () => {
  const v = mailboxKeys(ISS, 'sub-1', 'keybox-mail', BOX, 1);
  console.log('vector kem_seed', v.kem_seed.slice(0, 16), 'owner_seed', v.owner_seed.slice(0, 16));
});
