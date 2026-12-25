const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { verifyIdToken, enrollFirebase, firebaseHolderRef, createJwksCache } = require('./firebaseEnrollment.cjs');
const { configureIdentityHash } = require('./identityHash.cjs');
const { scopeAllowed } = require('./scopePolicy.cjs');
const { enrollmentMessage } = require('./separatedPublication.cjs');

configureIdentityHash(Buffer.alloc(32, 9));
const google = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...google.publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
const keys = { keys: [jwk] };
const authority = crypto.generateKeyPairSync('ml-dsa-65');
const device = require('./pqKey.cjs').rawPublicHex(crypto.generateKeyPairSync('ml-dsa-65').publicKey);
const now = 1_800_000_000, project = 'shychat-test';

function token(claims = {}, { key = google.privateKey, kid = 'k1', alg = 'RS256' } = {}) {
  const enc = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const body = { iss: `https://securetoken.google.com/${project}`, aud: project, sub: 'uid-alice', iat: now - 10, exp: now + 3000, auth_time: now - 20,
    firebase: { sign_in_provider: 'password' }, ...claims };
  const head = enc({ alg, kid, typ: 'JWT' }) + '.' + enc(body);
  return head + '.' + crypto.sign('RSA-SHA256', Buffer.from(head), key).toString('base64url');
}

test('a Firebase ID token for the tenant project gives its uid; anything else is refused', () => {
  assert.equal(verifyIdToken(token(), project, keys, now), 'uid-alice');
  assert.equal(verifyIdToken(token({ firebase: { sign_in_provider: 'anonymous' } }), project, keys, now), 'uid-alice');
  assert.throws(() => verifyIdToken(token({ aud: 'another-project' }), project, keys, now), /another project/);
  assert.throws(() => verifyIdToken(token({ iss: 'https://securetoken.google.com/another-project' }), project, keys, now), /another project/);
  assert.throws(() => verifyIdToken(token({ exp: now - 120 }), project, keys, now), /Expired/);
  assert.throws(() => verifyIdToken(token({ iat: now + 600 }), project, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken(token({ sub: '' }), project, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken(token({}, { key: other.privateKey }), project, keys, now), /signature/);
  assert.throws(() => verifyIdToken(token({}, { kid: 'nope' }), project, keys, now), /Unknown/);
  assert.throws(() => verifyIdToken(token({}, { alg: 'none' }), project, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken(token(), undefined, keys, now), /no Firebase project/);
  assert.throws(() => verifyIdToken('a.b', project, keys, now), /Invalid/);
});

test('enrollment signs the gate enrollment message over a keyed identity_hash; the uid never leaves', () => {
  const scope = 'shychat/chat/room-1';
  const out = enrollFirebase({ scope, device_pub_key: device }, 'uid-alice', authority.privateKey);
  assert.match(out.identity_hash, /^[0-9a-f]{64}$/);
  assert.ok(crypto.verify(null, enrollmentMessage(device, scope, out.identity_hash), authority.publicKey, Buffer.from(out.idv_attestation_sig, 'base64')));
  assert.equal(JSON.stringify(out).includes('uid-alice'), false);
  // Not recomputable from the uid without the enclave's key.
  assert.notEqual(out.identity_hash, crypto.createHash('sha256').update('uid-alice\n' + scope).digest('hex'));
  // One entry per account per scope: stable for the same account, distinct across scopes and accounts.
  assert.equal(enrollFirebase({ scope, device_pub_key: device }, 'uid-alice', authority.privateKey).identity_hash, out.identity_hash);
  assert.notEqual(enrollFirebase({ scope: 'shychat/chat/room-2', device_pub_key: device }, 'uid-alice', authority.privateKey).identity_hash, out.identity_hash);
  assert.notEqual(enrollFirebase({ scope, device_pub_key: device }, 'uid-bob', authority.privateKey).identity_hash, out.identity_hash);
  const weighted = enrollFirebase({ scope: 'shychat/voting/p1', device_pub_key: device }, 'uid-alice', authority.privateKey, { weight: 3 });
  assert.equal(weighted.weight, 3);
  assert.ok(crypto.verify(null, enrollmentMessage(device, 'shychat/voting/p1', weighted.identity_hash, 3), authority.publicKey, Buffer.from(weighted.idv_attestation_sig, 'base64')));
  assert.equal(firebaseHolderRef('uid-alice', 'shychat'), enrollFirebase({ scope: 'shychat/recovery/holder', device_pub_key: device }, 'uid-alice', authority.privateKey).identity_hash);
  assert.throws(() => enrollFirebase({ scope: 'shychat/wire/x', device_pub_key: device }, 'uid-alice', authority.privateKey), /scope/);
  assert.throws(() => enrollFirebase({ scope, device_pub_key: 'ab' }, 'uid-alice', authority.privateKey), /device key/);
});

test('scope policy: the firebase path attests only firebase tenants, and no other path attests them', () => {
  for (const [core, id] of [['voting', 'p'], ['store', 'b'], ['chat', 'm'], ['notes', 'receive'], ['recovery', 'holder']]) assert.ok(scopeAllowed('firebase', core, id, 'firebase'));
  assert.equal(scopeAllowed('firebase', 'wire', 'x', 'firebase'), false);
  assert.equal(scopeAllowed('didit', 'voting', 'p', 'firebase'), false);
  assert.equal(scopeAllowed('firebase', 'voting', 'p', 'didit'), false);
  assert.equal(scopeAllowed('firebase', 'voting', 'p', 'wallet'), false);
});

test('Google keys are cached for their max-age', async () => {
  let calls = 0, t = 0;
  const fetchImpl = async () => { calls++; return { ok: true, json: async () => keys, headers: { get: () => 'public, max-age=100' } }; };
  const cache = createJwksCache({ fetchImpl, now: () => t });
  assert.deepEqual(await cache(), keys); await cache(); assert.equal(calls, 1);
  t = 101_000; await cache(); assert.equal(calls, 2);
  const down = createJwksCache({ fetchImpl: async () => ({ ok: false }) });
  await assert.rejects(down(), /unavailable/);
});
