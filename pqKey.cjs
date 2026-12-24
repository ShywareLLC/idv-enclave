// pqKey.cjs -- the enclave's post-quantum signing key: ML-DSA-65 (FIPS 204),
// generated once on first boot, never transmitted, kept next to the Ed25519
// key. It signs the same release messages as the Ed25519 key (a hybrid
// signature: the chain requires both signatures once configured; core
// protocol/pqsig). Needs Node 24+ (OpenSSL 3.5); on an older runtime this
// returns null and releases stay Ed25519-only.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

function supported() {
  try { crypto.generateKeyPairSync("ml-dsa-65"); return true; } catch { return false; }
}

/** Raw (FIPS 204) public key bytes, hex: what core's --release-authority-pq-pubkey-file holds. */
function rawPublicHex(publicKey) {
  return Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url").toString("hex");
}

// file: one key per role. enclave_mldsa65.pem is the release authority's;
// poll_mldsa65.pem is the poll operator's partner to its RSA key.
function loadOrGenerate(keyDir, log = console.log, file = "enclave_mldsa65.pem") {
  if (!supported()) { log("ML-DSA-65 unavailable on this Node runtime: releases stay Ed25519-only."); return null; }
  const priv = path.join(keyDir, file);
  let privateKey;
  if (fs.existsSync(priv)) privateKey = crypto.createPrivateKey(fs.readFileSync(priv, "utf8"));
  else {
    ({ privateKey } = crypto.generateKeyPairSync("ml-dsa-65"));
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    log(`Generated the enclave's ML-DSA-65 key ${file} -- this only happens once, ever.`);
  }
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey, publicKeyHex: rawPublicHex(publicKey) };
}

/** The ML-DSA-65 signature over `message`, base64 (Go []byte JSON), or undefined without a key. */
function signPq(pq, message) {
  return pq ? crypto.sign(null, message, pq.privateKey).toString("base64") : undefined;
}

// ---- hybrid voter keys ------------------------------------------------
// A per-poll voter key may be hybrid: Ed25519 (voter_pub_key) plus an
// ML-DSA-65 key (voter_pub_key_pq, raw FIPS 204 bytes, hex) from its own
// random seed -- never derived from the Ed25519 key, which a quantum
// adversary holding the Ed25519 public key could recover. The enclave binds
// both keys with its ML-DSA-65 key (idv_attestation_sig_pq); admission then
// checks the voter's ML-DSA-65 signature next to the Ed25519 one.

const PQ_PUB_HEX = /^[0-9a-f]{3904}$/; // 1952 bytes

function publicKeyFromHex(hex) {
  if (!PQ_PUB_HEX.test(hex || "")) throw new Error("voter_pub_key_pq must be a 1952-byte ML-DSA-65 key in hex");
  return crypto.createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
}

/** What the enclave's ML-DSA-65 key signs to bind a hybrid voter key to an identity in a scope. */
function voterPqEnrollmentMessage(voterPubKey, voterPubKeyPq, scope, identityHash, weight) {
  const pqHash = crypto.createHash("sha256").update(Buffer.from(voterPubKeyPq, "hex")).digest("hex");
  return crypto.createHash("sha256").update(["shyware-voter-pq-enrollment-v1", voterPubKey, pqHash, scope, identityHash,
    ...(weight === undefined ? [] : ["weight:" + weight])].join("\n")).digest();
}

/** idv_attestation_sig_pq for a hybrid voter key, or undefined (no key on the request, or no ML-DSA on this runtime). */
function attestVoterPq(pq, { voterPubKey, voterPubKeyPq, scope, identityHash, weight }) {
  if (!pq || voterPubKeyPq === undefined) return undefined;
  publicKeyFromHex(voterPubKeyPq);
  return signPq(pq, voterPqEnrollmentMessage(voterPubKey, voterPubKeyPq, scope, identityHash, weight));
}

function verifyPq(publicKey, message, signatureBase64) {
  try { return crypto.verify(null, Buffer.from(message), publicKey, Buffer.from(String(signatureBase64 || ""), "base64")); } catch { return false; }
}

module.exports = { supported, loadOrGenerate, rawPublicHex, signPq, PQ_PUB_HEX, publicKeyFromHex, voterPqEnrollmentMessage, attestVoterPq, verifyPq };
