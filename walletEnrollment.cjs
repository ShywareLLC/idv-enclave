// Wallet enrollment: proves the participant controls the wallet before the
// enclave enrolls their device key for a scope. Same output as a Didit
// enrollment (an idv_attestation_sig over sha256(device_pub || scope ||
// identity_hash)), so the admission gate never needs to know which provider
// enrolled a participant. Before this, a wallet identity was any address
// anyone typed: nothing proved ownership.
//
// The wallet signs, with EIP-191 personal_sign, the message from
// walletEnrollmentMessage(scope, devicePubKey, issuedAt). identity_hash is
// keyed (identityHash.cjs walletIdentityHashOf): an HMAC under a key only this
// enclave derives, so a public address can't be hashed to find its entry.
const crypto = require('node:crypto');
const { secp256k1 } = require('@noble/curves/secp256k1.js');
const { keccak_256 } = require('@noble/hashes/sha3.js');

const MAX_AGE_SECONDS = 600;
const hex32 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

// A hybrid device pair's ML-DSA-65 key (hex) adds its SHA-256 on a last
// line, so the wallet signs it too and it can't be swapped on the way in.
function walletEnrollmentMessage(scope, devicePubKey, issuedAt, devicePubKeyPq) {
  return `Shyware enrollment\nscope: ${scope}\ndevice: ${devicePubKey}\nissued: ${issuedAt}`
    + (devicePubKeyPq === undefined ? '' : `\ndevice_pq: ${crypto.createHash('sha256').update(Buffer.from(devicePubKeyPq, 'hex')).digest('hex')}`);
}

// The address that signed message with EIP-191 personal_sign, lowercase, or throws.
function recoverPersonalSign(message, signatureHex) {
  const sig = Buffer.from(String(signatureHex || '').replace(/^0x/, ''), 'hex');
  if (sig.length !== 65) throw new Error('Invalid wallet signature');
  let v = sig[64];
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error('Invalid wallet signature');
  const body = Buffer.from(message, 'utf8');
  const digest = keccak_256(Buffer.concat([Buffer.from(`\x19Ethereum Signed Message:\n${body.length}`, 'utf8'), body]));
  // noble/curves 2: the 'recovered' format is the recovery byte followed by
  // r||s; the digest is already keccak-256, so no prehash.
  const recovered = Buffer.concat([Buffer.from([v]), sig.subarray(0, 64)]);
  const pub = secp256k1.recoverPublicKey(recovered, digest, { prehash: false });
  const uncompressed = secp256k1.Point.fromBytes(pub).toBytes(false).subarray(1);
  return '0x' + Buffer.from(keccak_256(uncompressed)).subarray(12).toString('hex');
}

function walletIdentityHash(address, scope) {
  return require('./identityHash.cjs').walletIdentityHashOf(address, scope);
}

// The holder_ref a tenant's grant names for this wallet: its keyed identity
// for "<tenant>/recovery/holder", as an Identus credential's holder_ref is the
// holder's Didit identity for that scope (identusAdmission.cjs).
function walletHolderRef(address, tenant) {
  return walletIdentityHash(address, `${tenant}/recovery/holder`);
}

// Checks the request and returns {identity_hash, idv_attestation_sig (base64)}.
// The signed message is the gate's enrollment message (separatedPublication.cjs
// enrollmentMessage): sha256(device_pub || scope || identity_hash), plus
// ":weight:<w>" when `weight` is given (a weighted poll, the weight a grant fixed).
function enrollWallet({ scope, device_pub_key, device_pub_key_pq, wallet_address, wallet_sig, issued_at }, privateKey, now = Math.floor(Date.now() / 1000), { weight, pqKey = null } = {}) {
  if (typeof scope !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}\/((store|chat|wire|voting)\/[A-Za-z0-9._:-]{1,128}|recovery\/holder)$/.test(scope)) throw new Error('Invalid scope');
  if (!hex32(device_pub_key)) throw new Error('Invalid device key');
  const pq = require('./pqKey.cjs');
  if (device_pub_key_pq !== undefined && !pq.PQ_PUB_HEX.test(device_pub_key_pq)) throw new Error('Invalid post-quantum device key');
  if (typeof wallet_address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(wallet_address)) throw new Error('Invalid wallet address');
  if (!Number.isInteger(issued_at) || issued_at > now + 60 || now - issued_at > MAX_AGE_SECONDS) throw new Error('Stale enrollment request');
  const signer = recoverPersonalSign(walletEnrollmentMessage(scope, device_pub_key, issued_at, device_pub_key_pq), wallet_sig);
  if (signer !== wallet_address.toLowerCase()) throw new Error('The wallet did not sign this enrollment');
  const identityHash = walletIdentityHash(wallet_address, scope);
  const message = require('./separatedPublication.cjs').enrollmentMessage(device_pub_key, scope, identityHash, weight);
  const pqSig = pq.attestVoterPq(pqKey, { voterPubKey: device_pub_key, voterPubKeyPq: device_pub_key_pq, scope, identityHash, weight });
  return { identity_hash: identityHash, idv_attestation_sig: crypto.sign(null, message, privateKey).toString('base64'), ...(weight === undefined ? {} : { weight }), ...(pqSig ? { idv_attestation_sig_pq: pqSig } : {}) };
}

module.exports = { walletEnrollmentMessage, recoverPersonalSign, walletIdentityHash, walletHolderRef, enrollWallet, MAX_AGE_SECONDS };
