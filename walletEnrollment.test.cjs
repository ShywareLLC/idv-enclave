const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { keccak_256 } = require('@noble/hashes/sha3.js');
const { walletEnrollmentMessage, recoverPersonalSign, enrollWallet, walletIdentityHash } = require('./walletEnrollment.cjs');
const { configureIdentityHash } = require('./identityHash.cjs');

// A wallet: secp256k1 key, Ethereum address, EIP-191 personal_sign.
function wallet() {
  const priv = secp256k1.utils.randomSecretKey();
  const address = '0x' + Buffer.from(keccak_256(secp256k1.getPublicKey(priv, false).subarray(1))).subarray(12).toString('hex');
  const sign = message => {
    const body = Buffer.from(message, 'utf8');
    const digest = keccak_256(Buffer.concat([Buffer.from(`\x19Ethereum Signed Message:\n${body.length}`), body]));
    const sig = secp256k1.sign(digest, priv, { prehash: false, format: 'recovered' }); // recovery byte, then r||s
    return '0x' + Buffer.concat([Buffer.from(sig.subarray(1)), Buffer.from([27 + sig[0]])]).toString('hex');
  };
  return { address, sign };
}

test('an independent EIP-191 vector recovers its signer', () => {
  // web3.js docs: web3.eth.accounts.sign('Some data', '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318')
  const sig = '0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c';
  assert.equal(recoverPersonalSign('Some data', sig), '0x2c7536e3605d9c16a7a3d7b1898e529396a65c23');
  const w = wallet();
  assert.equal(recoverPersonalSign('Hello World', w.sign('Hello World')), w.address);
  assert.throws(() => recoverPersonalSign('Hello World', '0x00'));
});

test('the enclave enrolls a device only for the wallet that signed', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  configureIdentityHash(privateKey);
  const w = wallet();
  const other = wallet();
  const device = crypto.randomBytes(32).toString('hex');
  const scope = 'keybox/store/vault';
  const now = 1_800_000_000;
  const request = { scope, device_pub_key: device, wallet_address: w.address, issued_at: now, wallet_sig: w.sign(walletEnrollmentMessage(scope, device, now)) };

  const out = enrollWallet(request, privateKey, now + 5);
  assert.equal(out.identity_hash, walletIdentityHash(w.address, scope));
  const message = crypto.createHash('sha256').update(device + scope + out.identity_hash).digest();
  assert.ok(crypto.verify(null, message, publicKey, Buffer.from(out.idv_attestation_sig, 'base64')), 'same attestation shape as Didit enrollment');

  assert.throws(() => enrollWallet({ ...request, wallet_address: other.address }, privateKey, now), /did not sign/, 'claiming someone else\'s address');
  assert.throws(() => enrollWallet({ ...request, device_pub_key: crypto.randomBytes(32).toString('hex') }, privateKey, now), /did not sign/, 'another device');
  assert.throws(() => enrollWallet({ ...request, scope: 'keybox/store/other' }, privateKey, now), /did not sign/, 'another scope');
  assert.throws(() => enrollWallet(request, privateKey, now + 601), /Stale/);
  assert.throws(() => enrollWallet({ ...request, scope: 'Bad/store/x' }, privateKey, now), /Invalid scope/);
  // Address case doesn't change the identity.
  assert.equal(enrollWallet({ ...request, wallet_address: w.address.toUpperCase().replace('0X', '0x') }, privateKey, now).identity_hash, out.identity_hash);
});

test('a wallet entry is keyed: not sha256 of the public address, stable per enclave key and scope', () => {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const address = '0x2c7536e3605d9c16a7a3d7b1898e529396a65c23';
  const scope = 'keybox/store/vault';
  configureIdentityHash(privateKey);
  const keyed = walletIdentityHash(address, scope);
  assert.match(keyed, /^[0-9a-f]{64}$/);
  assert.notEqual(keyed, crypto.createHash('sha256').update(address + ':' + scope).digest('hex'));
  assert.equal(walletIdentityHash(address.toUpperCase().replace('0X', '0x'), scope), keyed);
  assert.notEqual(walletIdentityHash(address, 'keybox/store/other'), keyed);
  // Separate from the Didit key: the same input under identityHashOf differs.
  assert.notEqual(require('./identityHash.cjs').identityHashOf(address, scope), keyed);
  configureIdentityHash(crypto.generateKeyPairSync('ed25519').privateKey);
  assert.notEqual(walletIdentityHash(address, scope), keyed);
  configureIdentityHash(privateKey);
  assert.equal(walletIdentityHash(address, scope), keyed);
});

test('a weighted poll binds the grant weight exactly as the gate verifies it; the holder scope enrolls', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  configureIdentityHash(privateKey);
  const { enrollmentMessage } = require('./separatedPublication.cjs');
  const { walletHolderRef } = require('./walletEnrollment.cjs');
  const w = wallet();
  const device = crypto.randomBytes(32).toString('hex');
  const now = 1_800_000_000;
  const req = scope => ({ scope, device_pub_key: device, wallet_address: w.address, issued_at: now, wallet_sig: w.sign(walletEnrollmentMessage(scope, device, now)) });

  const scope = 'dao/voting/prop-7';
  const weighted = enrollWallet(req(scope), privateKey, now, { weight: 40 });
  assert.equal(weighted.weight, 40);
  assert.ok(crypto.verify(null, enrollmentMessage(device, scope, weighted.identity_hash, 40), publicKey, Buffer.from(weighted.idv_attestation_sig, 'base64')));
  assert.ok(!crypto.verify(null, enrollmentMessage(device, scope, weighted.identity_hash, 41), publicKey, Buffer.from(weighted.idv_attestation_sig, 'base64')));

  const plain = enrollWallet(req(scope), privateKey, now);
  assert.equal(plain.weight, undefined);
  assert.ok(crypto.verify(null, crypto.createHash('sha256').update(device + scope + plain.identity_hash).digest(), publicKey, Buffer.from(plain.idv_attestation_sig, 'base64')));

  const holder = enrollWallet(req('dao/recovery/holder'), privateKey, now);
  assert.equal(holder.identity_hash, walletHolderRef(w.address, 'dao'));
  assert.notEqual(holder.identity_hash, weighted.identity_hash);
  assert.throws(() => enrollWallet(req('dao/recovery/other'), privateKey, now), /Invalid scope/);
});

// A hybrid device key: the wallet signs the hash of its ML-DSA-65 key, and
// the enclave binds both keys with its own ML-DSA-65 key, the enrollment
// admission checks (separatedPublication.cjs) whatever the provider.
test('a hybrid device key gets the post-quantum enrollment signature too', () => {
  const pqKey = require('./pqKey.cjs');
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  configureIdentityHash(privateKey);
  const enclavePq = crypto.generateKeyPairSync('ml-dsa-65');
  const w = wallet();
  const device = crypto.randomBytes(32).toString('hex');
  const devicePq = pqKey.rawPublicHex(crypto.generateKeyPairSync('ml-dsa-65').publicKey);
  const scope = 'bigglom/voting/p1';
  const now = 1_800_000_000;
  const request = { scope, device_pub_key: device, device_pub_key_pq: devicePq, wallet_address: w.address, issued_at: now,
    wallet_sig: w.sign(walletEnrollmentMessage(scope, device, now, devicePq)) };
  const out = enrollWallet(request, privateKey, now, { pqKey: enclavePq });
  assert.ok(pqKey.verifyPq(enclavePq.publicKey, pqKey.voterPqEnrollmentMessage(device, devicePq, scope, out.identity_hash), out.idv_attestation_sig_pq));
  // The wallet signed the Ed25519-only message: the PQ signature can't be added.
  assert.throws(() => enrollWallet({ ...request, wallet_sig: w.sign(walletEnrollmentMessage(scope, device, now)) }, privateKey, now, { pqKey: enclavePq }), /did not sign/);
  const swapped = pqKey.rawPublicHex(crypto.generateKeyPairSync('ml-dsa-65').publicKey);
  assert.throws(() => enrollWallet({ ...request, device_pub_key_pq: swapped }, privateKey, now, { pqKey: enclavePq }), /did not sign/);
  assert.throws(() => enrollWallet({ ...request, device_pub_key_pq: 'ab' }, privateKey, now), /post-quantum/);
  // Ed25519-only enrollments are unchanged: no PQ signature.
  const plain = enrollWallet({ scope, device_pub_key: device, wallet_address: w.address, issued_at: now, wallet_sig: w.sign(walletEnrollmentMessage(scope, device, now)) }, privateKey, now, { pqKey: enclavePq });
  assert.equal(plain.idv_attestation_sig_pq, undefined);
});
