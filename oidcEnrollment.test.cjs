const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { oidcOf, verifyIdToken, enrollAccount, accountHolderRef, createIssuerKeys, createAccountCheck } = require('./oidcEnrollment.cjs');
const { configureIdentityHash } = require('./identityHash.cjs');
const { scopeAllowed } = require('./scopePolicy.cjs');
const { enrollmentMessage } = require('./separatedPublication.cjs');

configureIdentityHash(Buffer.alloc(32, 9));
const idp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const keys = { keys: [{ ...idp.publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] };
const authority = crypto.generateKeyPairSync('ml-dsa-65');
const device = require('./pqKey.cjs').rawPublicHex(crypto.generateKeyPairSync('ml-dsa-65').publicKey);
const now = 1_800_000_000;
const issuer = 'https://cognito-idp.us-east-2.amazonaws.com/us-east-2_Example';
const oidc = { issuer, audiences: ['client-web', 'client-ios'] };

function token(claims = {}, { key = idp.privateKey, kid = 'k1', alg = 'RS256' } = {}) {
  const enc = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const body = { iss: issuer, aud: 'client-web', sub: 'sub-alice', token_use: 'id', iat: now - 10, exp: now + 3000, ...claims };
  const head = enc({ alg, kid, typ: 'JWT' }) + '.' + enc(body);
  return head + '.' + crypto.sign('RSA-SHA256', Buffer.from(head), key).toString('base64url');
}

test('the manifest sign-in is read as core checks it', () => {
  assert.deepEqual(oidcOf({ auth: { oidc } }), oidc);
  for (const bad of [{}, { auth: {} }, { auth: { oidc: { issuer: 'http://x', audiences: ['a'] } } }, { auth: { oidc: { issuer: issuer + '/', audiences: ['a'] } } },
    { auth: { oidc: { issuer, audiences: [] } } }]) assert.equal(oidcOf(bad), null);
});

test('an ID token from the tenant sign-in gives its subject; anything else is refused', () => {
  assert.equal(verifyIdToken(token(), oidc, keys, now), 'sub-alice');
  assert.equal(verifyIdToken(token({ aud: 'client-ios' }), oidc, keys, now), 'sub-alice');
  // Firebase ID tokens carry no token_use; aud may be a list with azp.
  assert.equal(verifyIdToken(token({ token_use: undefined, aud: ['client-web', 'x'], azp: 'client-web' }), oidc, keys, now), 'sub-alice');
  assert.throws(() => verifyIdToken(token({ aud: ['client-web', 'x'], azp: 'x' }), oidc, keys, now), /another app/);
  assert.throws(() => verifyIdToken(token({ token_use: 'access' }), oidc, keys, now), /ID token is required/);
  assert.throws(() => verifyIdToken(token({ aud: 'someone-else' }), oidc, keys, now), /another app/);
  assert.throws(() => verifyIdToken(token({ iss: issuer + 'x' }), oidc, keys, now), /another sign-in/);
  assert.throws(() => verifyIdToken(token({ exp: now - 120 }), oidc, keys, now), /Expired/);
  assert.throws(() => verifyIdToken(token({ iat: now + 600 }), oidc, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken(token({ sub: '' }), oidc, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken(token({}, { key: other.privateKey }), oidc, keys, now), /signature/);
  assert.throws(() => verifyIdToken(token({}, { kid: 'nope' }), oidc, keys, now), /Unknown/);
  assert.throws(() => verifyIdToken(token({}, { alg: 'none' }), oidc, keys, now), /Invalid/);
  assert.throws(() => verifyIdToken('a.b', oidc, keys, now), /Invalid/);
});

test('an account enrollment signs the gate message over a keyed identity_hash; the subject never leaves', () => {
  const scope = 'shychat/store/room-1', acct = { issuer, sub: 'sub-alice' };
  const out = enrollAccount({ scope, device_pub_key: device }, acct, authority.privateKey);
  assert.ok(crypto.verify(null, enrollmentMessage(device, scope, out.identity_hash), authority.publicKey, Buffer.from(out.idv_attestation_sig, 'base64')));
  assert.equal(JSON.stringify(out).includes('sub-alice'), false);
  assert.equal(enrollAccount({ scope, device_pub_key: device }, acct, authority.privateKey).identity_hash, out.identity_hash);
  assert.notEqual(enrollAccount({ scope: 'shychat/store/room-2', device_pub_key: device }, acct, authority.privateKey).identity_hash, out.identity_hash);
  assert.notEqual(enrollAccount({ scope, device_pub_key: device }, { issuer, sub: 'sub-bob' }, authority.privateKey).identity_hash, out.identity_hash);
  // The same subject at another issuer is another account.
  assert.notEqual(enrollAccount({ scope, device_pub_key: device }, { issuer: 'https://securetoken.google.com/p', sub: 'sub-alice' }, authority.privateKey).identity_hash, out.identity_hash);
  const w = enrollAccount({ scope: 'shychat/voting/p1', device_pub_key: device }, acct, authority.privateKey, { weight: 3 });
  assert.ok(crypto.verify(null, enrollmentMessage(device, 'shychat/voting/p1', w.identity_hash, 3), authority.publicKey, Buffer.from(w.idv_attestation_sig, 'base64')));
  assert.equal(accountHolderRef(issuer, 'sub-alice', 'shychat'), enrollAccount({ scope: 'shychat/recovery/holder', device_pub_key: device }, acct, authority.privateKey).identity_hash);
  assert.throws(() => enrollAccount({ scope: 'shychat/wire/x', device_pub_key: device }, acct, authority.privateKey), /scope/);
});

test('scope policy: only none tenants enroll by sign-in, and only through that path', () => {
  for (const [core, id] of [['voting', 'p'], ['store', 'b'], ['chat', 'm'], ['notes', 'receive'], ['recovery', 'holder']]) assert.ok(scopeAllowed('none', core, id, 'oidc'));
  assert.equal(scopeAllowed('none', 'wire', 'x', 'oidc'), false);
  assert.equal(scopeAllowed('didit', 'voting', 'p', 'oidc'), false);
  assert.equal(scopeAllowed('none', 'voting', 'p', 'didit'), false);
});

test('issuer keys come from its discovery document, are cached, and must name the same issuer', async () => {
  let calls = [], t = 0;
  const reply = (body, cc = 'max-age=100') => ({ ok: true, json: async () => body, headers: { get: () => cc } });
  const fetchImpl = async (url) => { calls.push(url); return url.endsWith('openid-configuration') ? reply({ issuer, jwks_uri: issuer + '/.well-known/jwks.json' }) : reply(keys); };
  const keysFor = createIssuerKeys({ fetchImpl, now: () => t });
  assert.deepEqual(await keysFor(issuer), keys); await keysFor(issuer);
  assert.deepEqual(calls, [issuer + '/.well-known/openid-configuration', issuer + '/.well-known/jwks.json']);
  t = 101_000; await keysFor(issuer); assert.equal(calls.length, 4);
  const liar = createIssuerKeys({ fetchImpl: async () => reply({ issuer: 'https://evil.example', jwks_uri: 'https://evil.example/k' }) });
  await assert.rejects(liar(issuer), /unavailable/);
});

test('device secrets: a tenant with a sign-in needs that account\'s ID token; others are unchanged', async () => {
  const manifests = { oneway: { identity: { provider: 'didit' }, auth: { oidc } }, legacy: { identity: { provider: 'didit' } } };
  const check = createAccountCheck({ manifestOf: async (t) => manifests[t] || null, keysFor: async () => keys, now: () => now });
  assert.equal(await check('oneway:sub-alice', { id_token: token() }), null);
  assert.match(await check('oneway:sub-bob', { id_token: token() }), /another account/);
  assert.match(await check('oneway:sub-alice', {}), /requires the account's ID token/);
  assert.match(await check('oneway:sub-alice', { id_token: token({ token_use: 'access' }) }), /ID token is required/);
  assert.equal(await check('legacy:sub-alice', {}), null);
  assert.equal(await check('firebaseUidOfThumbprint', {}), null);
  const down = createAccountCheck({ manifestOf: async () => manifests.oneway, keysFor: async () => { throw new Error('Sign-in keys unavailable'); } });
  await assert.rejects(down('oneway:sub-alice', { id_token: token() }), /unavailable/);
});

test('a conversation enrolls one message: each has its own unlinkable identity hash', () => {
  const scope = 'shychat/chat/conv-1', acct = { issuer, sub: 'sub-alice' };
  const n1 = 'a1'.repeat(32), n2 = 'b2'.repeat(32);
  const m1 = enrollAccount({ scope, device_pub_key: device, message_nonce: n1 }, acct, authority.privateKey);
  const m2 = enrollAccount({ scope, device_pub_key: device, message_nonce: n2 }, acct, authority.privateKey);
  assert.notEqual(m1.identity_hash, m2.identity_hash);
  assert.equal(enrollAccount({ scope, device_pub_key: device, message_nonce: n1 }, acct, authority.privateKey).identity_hash, m1.identity_hash);
  assert.ok(crypto.verify(null, enrollmentMessage(device, scope, m1.identity_hash, undefined, n1), authority.publicKey, Buffer.from(m1.idv_attestation_sig, 'base64')), 'the enrollment names its entry');
  assert.ok(!crypto.verify(null, enrollmentMessage(device, scope, m1.identity_hash), authority.publicKey, Buffer.from(m1.idv_attestation_sig, 'base64')), 'and is no plain enrollment');
  assert.throws(() => enrollAccount({ scope, device_pub_key: device }, acct, authority.privateKey), /message_nonce/);
  assert.throws(() => enrollAccount({ scope, device_pub_key: device, message_nonce: 'zz' }, acct, authority.privateKey), /message_nonce/);
  assert.throws(() => enrollAccount({ scope: 'shychat/store/b', device_pub_key: device, message_nonce: n1 }, acct, authority.privateKey), /only for chat/);
});

test('a channel enrolls one stream, as a conversation enrolls one message', () => {
  const scope = 'pass/cam/live', acct = { issuer, sub: 'sub-alice' };
  const a = enrollAccount({ scope, device_pub_key: device, message_nonce: 'c3'.repeat(32) }, acct, authority.privateKey);
  const b = enrollAccount({ scope, device_pub_key: device, message_nonce: 'd4'.repeat(32) }, acct, authority.privateKey);
  assert.notEqual(a.identity_hash, b.identity_hash);
  assert.throws(() => enrollAccount({ scope, device_pub_key: device }, acct, authority.privateKey), /message_nonce/);
});
