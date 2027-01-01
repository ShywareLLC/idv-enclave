// Sign-in accounts (a tenant's auth.oidc, apart from its identity provider).
//
// A tenant names its sign-in on chain: the OIDC issuer and the audiences (app
// client ids) whose ID tokens count, e.g. a Cognito user pool
// (https://cognito-idp.<region>.amazonaws.com/<pool>) or a Firebase project
// (https://securetoken.google.com/<project>). The enclave verifies the token
// itself, with the issuer's keys from its discovery document. Two uses:
//
//   1. Didit device secrets (voteShareGrants /device-secret/enroll): the
//      account a device secret is keyed to ("<tenant>:<sub>") is proven by
//      the account's own token, not taken from the account id the tenant's
//      server wrote into Didit's vendor_data.
//   2. Tenants that verify no one (identity.provider "none"): the account is
//      the only anchor. POST /enroll/oidc signs the gate's enrollment message
//      over identity_hash = HMAC(HKDF(seed, "shyware-account-identity-hash-v2"),
//      issuer + "\n" + sub + "\n" + scope). The subject never leaves the
//      enclave or reaches the ledger. One person can hold several accounts, so
//      this anchors accounts, not people: one entry per account per scope.
const crypto = require('node:crypto');

const CLOCK_SKEW = 60;
const b64urlJson = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
const httpsUrl = value => { try { const u = new URL(value); return u.protocol === 'https:' && !u.search && !u.hash; } catch { return false; } };

// The manifest's sign-in, or null. Shape as core checks it (registry.go checkOIDC).
function oidcOf(manifest) {
  const o = manifest?.auth?.oidc;
  if (!o || typeof o.issuer !== 'string' || !httpsUrl(o.issuer) || o.issuer.endsWith('/') ||
      !Array.isArray(o.audiences) || !o.audiences.length || o.audiences.some(a => typeof a !== 'string' || !a)) return null;
  return { issuer: o.issuer, audiences: o.audiences };
}

// The token's subject, or throws. keys: the issuer's JWKS {keys: [...]}.
function verifyIdToken(idToken, { issuer, audiences }, keys, now = Math.floor(Date.now() / 1000)) {
  if (typeof idToken !== 'string' || idToken.length > 8192) throw new Error('Invalid ID token');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('Invalid ID token');
  let header, claims;
  try { header = b64urlJson(parts[0]); claims = b64urlJson(parts[1]); } catch { throw new Error('Invalid ID token'); }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Invalid ID token');
  const jwk = (keys?.keys || []).find(k => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) throw new Error('Unknown signing key for this sign-in');
  const key = crypto.createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
  if (!crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), key, Buffer.from(parts[2], 'base64url'))) throw new Error('Invalid ID token signature');
  if (claims.iss !== issuer) throw new Error('This ID token is from another sign-in');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.some(a => audiences.includes(a)) || (aud.length > 1 && !audiences.includes(claims.azp))) throw new Error('This ID token is for another app');
  // Cognito marks its tokens; only an ID token names the account to an app.
  if (claims.token_use !== undefined && claims.token_use !== 'id') throw new Error('An ID token is required');
  if (!Number.isInteger(claims.exp) || claims.exp + CLOCK_SKEW <= now) throw new Error('Expired ID token');
  if (!Number.isInteger(claims.iat) || claims.iat > now + CLOCK_SKEW) throw new Error('Invalid ID token');
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 128) throw new Error('Invalid ID token');
  return claims.sub;
}

function accountIdentityHash(issuer, sub, scope, messageNonce) {
  return require('./identityHash.cjs').accountIdentityHashOf(issuer, sub, scope, messageNonce);
}

// The holder_ref a tenant's grant names for this account: its keyed identity
// for "<tenant>/recovery/holder", as for wallet holders.
function accountHolderRef(issuer, sub, tenant) {
  return accountIdentityHash(issuer, sub, `${tenant}/recovery/holder`);
}

// {identity_hash, idv_attestation_sig (base64)} over the gate's enrollment
// message, plus ":weight:<w>" when `weight` is given (a weighted poll).
// A chat scope (a conversation) enrolls one message: message_nonce is the
// message's own submission id (sha256(beacon || submission nonce), public once
// published) and goes into the hash, so a member's messages are not linkable
// to each other on the ledger, yet the same sign-in recomputes the hash for
// any of its entries (recovery needs no stored nonce). The enrollment names
// the id, and the gate checks it is the submission's. A cam scope (a channel)
// enrolls one stream the same way.
function enrollAccount({ scope, device_pub_key, message_nonce }, { issuer, sub }, privateKey, { weight } = {}) {
  if (typeof scope !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}\/((store|chat|voting|cam)\/[A-Za-z0-9._:-]{1,128}|recovery\/holder|notes\/receive|membership\/[0-9a-f]{64})$/.test(scope)) throw new Error('Invalid scope');
  if (typeof device_pub_key !== 'string' || !require('./pqKey.cjs').PUB_HEX.test(device_pub_key)) throw new Error('Invalid device key');
  if (typeof sub !== 'string' || !sub || typeof issuer !== 'string') throw new Error('Invalid ID token');
  const chat = ['chat', 'cam'].includes(scope.split('/')[1]);
  if (chat ? !/^[0-9a-f]{64}$/.test(message_nonce || '') : message_nonce !== undefined) throw new Error(chat ? 'A conversation enrolls one message, a channel one stream: message_nonce (32-byte hex) is required' : 'message_nonce is only for chat and cam');
  const identityHash = accountIdentityHash(issuer, sub, scope, chat ? message_nonce : undefined);
  const message = require('./separatedPublication.cjs').enrollmentMessage(device_pub_key, scope, identityHash, weight, chat ? message_nonce : undefined);
  return { identity_hash: identityHash, idv_attestation_sig: crypto.sign(null, message, privateKey).toString('base64'), ...(weight === undefined ? {} : { weight }),
    // A registration also says whose account it is (accountBinding.cjs), for browser approvals.
    ...require('./accountBinding.cjs').accountBinding(scope, identityHash, sub, privateKey) };
}

// Each issuer's keys, from its discovery document, cached for their max-age
// (an hour at most). The discovery document must name the same issuer.
function createIssuerKeys({ fetchImpl = globalThis.fetch, now = () => Date.now() } = {}) {
  const cache = new Map(); // issuer -> {keys, until, pending}
  const maxAgeOf = res => Math.min(Number((/max-age=(\d+)/.exec(res.headers?.get?.('cache-control') || '') || [])[1] || 300), 3600) * 1000;
  return async function keysFor(issuer) {
    const hit = cache.get(issuer);
    if (hit?.keys && now() < hit.until) return hit.keys;
    if (hit?.pending) return hit.pending;
    const pending = (async () => {
      const d = await fetchImpl(`${issuer}/.well-known/openid-configuration`);
      if (!d.ok) throw new Error('Sign-in keys unavailable');
      const doc = await d.json();
      if (doc.issuer !== issuer || !httpsUrl(doc.jwks_uri)) throw new Error('Sign-in keys unavailable');
      const k = await fetchImpl(doc.jwks_uri);
      if (!k.ok) throw new Error('Sign-in keys unavailable');
      const keys = await k.json();
      cache.set(issuer, { keys, until: now() + maxAgeOf(k) });
      return keys;
    })();
    cache.set(issuer, { ...(hit || {}), pending });
    try { return await pending; } catch (e) { cache.delete(issuer); throw e; }
  };
}

// The device-secret check (voteShareGrants checkAccount): for a tenant user
// id "<tenant>:<sub>" whose manifest names a sign-in, the body's id_token must
// be that account's. manifestOf(tenant) -> the tenant's on-chain manifest.
function createAccountCheck({ manifestOf, keysFor, now }) {
  return async function checkAccount(userId, body) {
    const m = /^([a-z0-9][a-z0-9_-]{0,62}):(.+)$/.exec(String(userId));
    if (!m) return null; // Thumbprint's own accounts, which carry no tenant
    const oidc = oidcOf(await manifestOf(m[1]));
    if (!oidc) return null;
    let sub;
    try { sub = verifyIdToken(body?.id_token, oidc, await keysFor(oidc.issuer), now?.()); } catch (e) {
      if (e.message === 'Sign-in keys unavailable') throw e;
      return body?.id_token ? e.message : 'This tenant requires the account\'s ID token (id_token)';
    }
    return sub === m[2] ? null : 'The ID token is for another account';
  };
}

module.exports = { oidcOf, verifyIdToken, accountIdentityHash, accountHolderRef, enrollAccount, createIssuerKeys, createAccountCheck };
