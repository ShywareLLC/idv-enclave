// identity_hash: a poll's participant entry (List 2).
//
// v1 was sha256(document_type:country:document_number || poll_id). Document
// numbers are few enough to try them all, so anyone could reverse a public
// participant entry into a document number, and anyone holding a shared
// entry could tie a name to one.
//
// v2 is HMAC-SHA256 under a key only this enclave can compute, derived (HKDF)
// from its root seed (pqKey.cjs rootSeed) -- the seed of the Ed25519 key it
// once signed with, kept as HKDF input only, so entries are stable across
// relaunches and across the move to ML-DSA-65 signatures. Without that key an entry
// can't be recomputed from a document number. Still one entry per document
// per poll, so uniqueness on the ledger is unchanged.
const crypto = require("node:crypto");

let hmacKey = null;
let walletKey = null;
let accountKey = null;

/// Called once at startup with the enclave's 32-byte root seed.
function configureIdentityHash(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) throw new Error("identity hash: a 32-byte root seed is required");
  hmacKey = Buffer.from(crypto.hkdfSync("sha256", seed, Buffer.alloc(0), Buffer.from("shyware-identity-hash-v2", "utf8"), 32));
  walletKey = Buffer.from(crypto.hkdfSync("sha256", seed, Buffer.alloc(0), Buffer.from("shyware-wallet-identity-hash-v2", "utf8"), 32));
  accountKey = Buffer.from(crypto.hkdfSync("sha256", seed, Buffer.alloc(0), Buffer.from("shyware-account-identity-hash-v2", "utf8"), 32));
}

function identityHashOf(documentKey, pollId) {
  if (!hmacKey) throw new Error("identity hash key not configured");
  return crypto.createHmac("sha256", hmacKey).update(`${documentKey}\n${pollId}`, "utf8").digest("hex");
}

// A wallet-enrolled participant's entry. v1 was sha256(lower(address) + ":" +
// scope): wallet addresses are public (every on-chain transfer shows one), so
// anyone could hash the addresses they know and find which of them took part
// in a scope. v2 is HMAC-SHA256 under its own key derived like the one above:
// still one entry per wallet per scope, but not recomputable from an address.
function walletIdentityHashOf(address, scope) {
  if (!walletKey) throw new Error("identity hash key not configured");
  return crypto.createHmac("sha256", walletKey).update(`${String(address).toLowerCase()}\n${scope}`, "utf8").digest("hex");
}

// A sign-in account's entry (oidcEnrollment.cjs), for a tenant that verifies
// no one: HMAC under its own derived key over issuer, subject and scope. The
// subject never leaves the enclave.
// messageNonce: chat only. Each message is its own enrollment, so one account's
// messages in a conversation carry unlinkable identity hashes (List 2 holds
// one entry per message, not per member).
function accountIdentityHashOf(issuer, sub, scope, messageNonce) {
  if (!accountKey) throw new Error("identity hash key not configured");
  const input = `${issuer}\n${sub}\n${scope}` + (messageNonce === undefined ? "" : `\n${messageNonce}`);
  return crypto.createHmac("sha256", accountKey).update(input, "utf8").digest("hex");
}

module.exports = { configureIdentityHash, identityHashOf, walletIdentityHashOf, accountIdentityHashOf };
