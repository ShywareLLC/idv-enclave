'use strict';
// Mailbox keys re-derived from the sign-in (Keybox Mail, keybox-mail tenant).
//
// A mail or key entry on the shychat core publishes an ML-KEM-768 key (mail
// to the address is sealed to it) and an ML-DSA-65 owner key (signs rekeys).
// Neither private half is stored anywhere: this enclave re-derives both on
// request for the signed-in account that owns them, on any device, so the
// owner remembers nothing.
//
//   material   = HMAC(HKDF(seed, "shyware-mail-key-v1"),
//                     issuer \n sub \n tenant \n mailbox_id \n version)
//   kem_seed   = HKDF-SHA256(material, info "shyware-mail-keys-v1")[0:64]
//   owner_seed = HKDF-SHA256(material, info "shyware-mail-keys-v1")[64:96]
//
// The anchor is the account (the user's choice, 2026-12-25): whoever holds a
// valid ID token for the account can re-derive its mailboxes' keys. The
// subject never leaves the enclave. The route serves only sealed requests
// (Oblivious HTTP), because Cloudflare terminates TLS in front of this
// service: a plain request would show it the ID token, and a plain response
// the private keys.
const crypto = require('node:crypto');

const MAILBOX = /^m-[0-9a-f]{32}$/;
const MAX_VERSION = 1_000_000;
let mailKey = null;

function configureMailKeys(rootSeed) {
  if (!Buffer.isBuffer(rootSeed) || rootSeed.length < 32) throw new Error('mail keys need the root seed');
  mailKey = Buffer.from(crypto.hkdfSync('sha256', rootSeed, Buffer.alloc(0), Buffer.from('shyware-mail-key-v1', 'utf8'), 32));
}

/** {kem_seed (64-byte hex), owner_seed (32-byte hex)} for one entry's version. */
function mailboxKeys(issuer, sub, tenant, mailboxId, version) {
  if (!mailKey) throw new Error('mail keys are not configured');
  if (typeof issuer !== 'string' || !issuer || typeof sub !== 'string' || !sub) throw new Error('An account is required');
  if (typeof tenant !== 'string' || !tenant || /\n/.test(tenant)) throw new Error('Invalid tenant');
  if (!MAILBOX.test(mailboxId || '')) throw new Error('Invalid mailbox id');
  if (!Number.isInteger(version) || version < 1 || version > MAX_VERSION) throw new Error('Invalid key version');
  const material = crypto.createHmac('sha256', mailKey).update([issuer, sub, tenant, mailboxId, String(version)].join('\n')).digest();
  const out = Buffer.from(crypto.hkdfSync('sha256', material, Buffer.alloc(0), Buffer.from('shyware-mail-keys-v1', 'utf8'), 96));
  return { kem_seed: out.subarray(0, 64).toString('hex'), owner_seed: out.subarray(64, 96).toString('hex') };
}

module.exports = { configureMailKeys, mailboxKeys, MAILBOX };
