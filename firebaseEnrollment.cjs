// Firebase enrollment: for tenants whose on-chain identity.provider is
// "firebase" (shychat, shybrowser). The enclave verifies the person's Firebase
// ID token itself (RS256 against Google's securetoken keys; aud and iss name
// the tenant's identity.firebase_project_id) and enrolls their device key for
// a scope. Same output as a Didit or wallet enrollment (an idv_attestation_sig
// over the gate's enrollment message), so the admission gate never needs to
// know which provider enrolled a participant.
//
// identity_hash is keyed (identityHash.cjs firebaseIdentityHashOf): an HMAC
// under a key only this enclave derives, over uid + "\n" + scope. The uid
// never leaves the enclave and never reaches the ledger (the 2026-10-04 flaw,
// a raw uid on chain, stays closed).
//
// What this anchors: a Firebase account, not a person. One person can hold
// several accounts (and an anonymous sign-in is an account with no one behind
// it), so a firebase tenant gets one entry per account per scope. That suits
// shychat's multiple accounts and shybrowser's accountless use; it is not
// one-person-one-vote, which is what Didit is for.
const crypto = require('node:crypto');

const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const PROJECT_ID = /^[a-z][a-z0-9-]{4,29}$/;
const CLOCK_SKEW = 60;

const b64urlJson = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

// The token's uid, or throws. keys: Google's JWKS {keys: [{kid, kty, n, e, ...}]}.
function verifyIdToken(idToken, projectId, keys, now = Math.floor(Date.now() / 1000)) {
  if (typeof projectId !== 'string' || !PROJECT_ID.test(projectId)) throw new Error('This tenant names no Firebase project');
  if (typeof idToken !== 'string' || idToken.length > 8192) throw new Error('Invalid Firebase ID token');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('Invalid Firebase ID token');
  let header, claims;
  try { header = b64urlJson(parts[0]); claims = b64urlJson(parts[1]); } catch { throw new Error('Invalid Firebase ID token'); }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Invalid Firebase ID token');
  const jwk = (keys?.keys || []).find(k => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) throw new Error('Unknown Firebase signing key');
  const key = crypto.createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
  const ok = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), key, Buffer.from(parts[2], 'base64url'));
  if (!ok) throw new Error('Invalid Firebase ID token signature');
  if (claims.aud !== projectId || claims.iss !== `https://securetoken.google.com/${projectId}`) throw new Error('This Firebase ID token is for another project');
  if (!Number.isInteger(claims.exp) || claims.exp + CLOCK_SKEW <= now) throw new Error('Expired Firebase ID token');
  if (!Number.isInteger(claims.iat) || claims.iat > now + CLOCK_SKEW) throw new Error('Invalid Firebase ID token');
  if (claims.auth_time !== undefined && (!Number.isInteger(claims.auth_time) || claims.auth_time > now + CLOCK_SKEW)) throw new Error('Invalid Firebase ID token');
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 128) throw new Error('Invalid Firebase ID token');
  return claims.sub;
}

function firebaseIdentityHash(uid, scope) {
  return require('./identityHash.cjs').firebaseIdentityHashOf(uid, scope);
}

// The holder_ref a tenant's grant names for this account: its keyed identity
// for "<tenant>/recovery/holder", as for wallet holders.
function firebaseHolderRef(uid, tenant) {
  return firebaseIdentityHash(uid, `${tenant}/recovery/holder`);
}

// Checks the request and returns {identity_hash, idv_attestation_sig (base64)}
// over the gate's enrollment message, plus ":weight:<w>" when `weight` is
// given (a weighted poll, the weight a grant fixed). uid: from verifyIdToken.
function enrollFirebase({ scope, device_pub_key }, uid, privateKey, { weight } = {}) {
  if (typeof scope !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}\/((store|chat|voting)\/[A-Za-z0-9._:-]{1,128}|recovery\/holder|notes\/receive)$/.test(scope)) throw new Error('Invalid scope');
  if (typeof device_pub_key !== 'string' || !require('./pqKey.cjs').PUB_HEX.test(device_pub_key)) throw new Error('Invalid device key');
  if (typeof uid !== 'string' || !uid) throw new Error('Invalid Firebase ID token');
  const identityHash = firebaseIdentityHash(uid, scope);
  const message = require('./separatedPublication.cjs').enrollmentMessage(device_pub_key, scope, identityHash, weight);
  return { identity_hash: identityHash, idv_attestation_sig: crypto.sign(null, message, privateKey).toString('base64'), ...(weight === undefined ? {} : { weight }) };
}

// Google's keys, cached for as long as their Cache-Control allows (an hour at most here).
function createJwksCache({ fetchImpl = globalThis.fetch, url = JWKS_URL, now = () => Date.now() } = {}) {
  let cached = null, until = 0, pending = null;
  return async function keys() {
    if (cached && now() < until) return cached;
    if (!pending) pending = (async () => {
      const res = await fetchImpl(url);
      if (!res.ok) throw new Error('Firebase signing keys unavailable');
      const body = await res.json();
      const maxAge = Number((/max-age=(\d+)/.exec(res.headers?.get?.('cache-control') || '') || [])[1] || 300);
      cached = body; until = now() + Math.min(maxAge, 3600) * 1000;
      return body;
    })().finally(() => { pending = null; });
    return pending;
  };
}

module.exports = { verifyIdToken, firebaseIdentityHash, firebaseHolderRef, enrollFirebase, createJwksCache, JWKS_URL };
