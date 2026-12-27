'use strict';
// Values re-derived from the sign-in (auth.oidc), so nobody stores a key: not
// the device, not the consumer's server. As mailKeys.cjs does for mailboxes.
//
//   owner tag   an opaque tag for "this account owns this", for a consumer to
//               put wherever its provider keeps metadata (a streaming
//               provider's passthrough, a row, a file name). Only this
//               enclave can compute it, and only for an account that presents
//               a valid ID token, so a consumer can check ownership one
//               request at a time but can't map its users to their things.
//     tag = HMAC(HKDF(seed, "shyware-owner-tag-v1"), issuer \n sub \n tenant \n purpose)
//
//   stream key  a shycam creator stream's ML-DSA-65 seed, re-derived on any
//               device for the account that registered the stream; the device
//               keeps only the stream's nonce until its records are written.
//     seed = HMAC(HKDF(seed, "shycam-stream-key-v1"), issuer \n sub \n tenant \n channel \n stream_nonce)
//
// The subject never leaves the enclave. Stream keys are private keys and are
// served only over Oblivious HTTP (server.js); a tag is not secret, but it is
// bound to the account, so it goes only to the account's own token holder.
const crypto = require('node:crypto');

const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const LABEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HEX32 = /^[0-9a-f]{64}$/;
let tagKey = null;
let streamKey = null;

function configureOwnerKeys(rootSeed) {
  if (!Buffer.isBuffer(rootSeed) || rootSeed.length < 32) throw new Error('owner keys need the root seed');
  const derive = (info) => Buffer.from(crypto.hkdfSync('sha256', rootSeed, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32));
  tagKey = derive('shyware-owner-tag-v1');
  streamKey = derive('shycam-stream-key-v1');
}

function account(issuer, sub) {
  if (typeof issuer !== 'string' || !issuer || /\n/.test(issuer) || typeof sub !== 'string' || !sub || /\n/.test(sub)) throw new Error('An account is required');
}

/** The account's owner tag for one purpose in one tenant (64 hex). */
function ownerTag(issuer, sub, tenant, purpose) {
  if (!tagKey) throw new Error('owner keys are not configured');
  account(issuer, sub);
  if (!TENANT.test(tenant || '')) throw new Error('Invalid tenant');
  if (!LABEL.test(purpose || '')) throw new Error('Invalid purpose');
  return crypto.createHmac('sha256', tagKey).update([issuer, sub, tenant, purpose].join('\n')).digest('hex');
}

/** A creator stream's ML-DSA-65 seed (64 hex) for the account, channel and stream nonce. */
function streamSeed(issuer, sub, tenant, channelId, streamNonce) {
  if (!streamKey) throw new Error('owner keys are not configured');
  account(issuer, sub);
  if (!TENANT.test(tenant || '')) throw new Error('Invalid tenant');
  if (!LABEL.test(channelId || '')) throw new Error('Invalid channel id');
  if (!HEX32.test(streamNonce || '')) throw new Error('Invalid stream nonce');
  return crypto.createHmac('sha256', streamKey).update([issuer, sub, tenant, channelId, streamNonce].join('\n')).digest('hex');
}

module.exports = { configureOwnerKeys, ownerTag, streamSeed, LABEL, HEX32 };
