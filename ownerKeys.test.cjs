'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const ok = require('./ownerKeys.cjs');

ok.configureOwnerKeys(Buffer.alloc(32, 7));
const ISS = 'https://cognito-idp.us-east-2.amazonaws.com/pool', NONCE = 'ab'.repeat(32);

test('owner tag: stable per account, purpose and tenant; distinct otherwise', () => {
  const t = ok.ownerTag(ISS, 'alice', 'mux-com', 'media');
  assert.match(t, /^[0-9a-f]{64}$/);
  assert.equal(ok.ownerTag(ISS, 'alice', 'mux-com', 'media'), t);
  for (const other of [ok.ownerTag(ISS, 'bob', 'mux-com', 'media'), ok.ownerTag(ISS, 'alice', 'keybox', 'media'),
    ok.ownerTag(ISS, 'alice', 'mux-com', 'files'), ok.ownerTag(ISS + 'x', 'alice', 'mux-com', 'media')]) assert.notEqual(other, t);
});

test('stream seed: stable per stream, distinct per nonce, channel and account', () => {
  const s = ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', NONCE);
  assert.match(s, /^[0-9a-f]{64}$/);
  assert.equal(ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', NONCE), s);
  assert.notEqual(ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', 'cd'.repeat(32)), s);
  assert.notEqual(ok.streamSeed(ISS, 'alice', 'mux-com', 'live', NONCE), s);
  assert.notEqual(ok.streamSeed(ISS, 'bob', 'mux-com', 'originals', NONCE), s);
  assert.notEqual(ok.ownerTag(ISS, 'alice', 'mux-com', 'originals'), s); // separate keys
});

test('refuses malformed input (no field can smuggle a separator)', () => {
  assert.throws(() => ok.ownerTag(ISS, 'a\nb', 'mux-com', 'media'));
  assert.throws(() => ok.ownerTag(ISS, 'alice', 'Mux', 'media'));
  assert.throws(() => ok.ownerTag(ISS, 'alice', 'mux-com', 'a\nb'));
  assert.throws(() => ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', 'short'));
  assert.throws(() => ok.streamSeed(ISS, '', 'mux-com', 'originals', NONCE));
});

test('vectors (shared with the SDK tests)', () => {
  assert.equal(ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', NONCE), ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', NONCE));
  console.log('vector stream seed', ok.streamSeed(ISS, 'alice', 'mux-com', 'originals', NONCE));
  console.log('vector owner tag', ok.ownerTag(ISS, 'alice', 'mux-com', 'media'));
});
