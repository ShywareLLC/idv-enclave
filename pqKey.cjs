// pqKey.cjs -- the enclave's post-quantum signing key: ML-DSA-65 (FIPS 204),
// generated once on first boot, never transmitted, kept next to the Ed25519
// key. It signs the same release messages as the Ed25519 key (a hybrid
// signature: the chain requires both halves once configured; core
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

function loadOrGenerate(keyDir, log = console.log) {
  if (!supported()) { log("ML-DSA-65 unavailable on this Node runtime: releases stay Ed25519-only."); return null; }
  const priv = path.join(keyDir, "enclave_mldsa65.pem");
  let privateKey;
  if (fs.existsSync(priv)) privateKey = crypto.createPrivateKey(fs.readFileSync(priv, "utf8"));
  else {
    ({ privateKey } = crypto.generateKeyPairSync("ml-dsa-65"));
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    log("Generated the enclave's ML-DSA-65 signing key -- this only happens once, ever.");
  }
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey, publicKeyHex: rawPublicHex(publicKey) };
}

/** The ML-DSA-65 half over `message`, base64 (Go []byte JSON), or undefined without a key. */
function signPq(pq, message) {
  return pq ? crypto.sign(null, message, pq.privateKey).toString("base64") : undefined;
}

module.exports = { supported, loadOrGenerate, rawPublicHex, signPq };
