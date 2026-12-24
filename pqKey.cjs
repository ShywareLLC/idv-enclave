// pqKey.cjs -- the enclave's signing keys: ML-DSA-65 (FIPS 204), the only
// signature scheme Shyware uses (core protocol/pqsig). One key per role,
// generated once on first boot and never transmitted: enclave_mldsa65.pem
// signs attestations, releases, recovery approvals, audit heads and stamps;
// poll_mldsa65.pem is the poll operator's. Needs Node 24+ (OpenSSL 3.5).
//
// The root seed (rootSeed) is a separate 32-byte secret, used only as HKDF
// input (identity_hash keys, OHTTP gateway keys), never to sign. An enclave
// set up before 2026-12-24 keeps its seed in enclave_ed25519.pem (the seed
// of the Ed25519 key it once signed with; that key signs nothing now and its
// public key is no longer published), so identity hashes and the OHTTP key
// configuration clients pin are unchanged.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PUB_HEX = /^[0-9a-f]{3904}$/; // 1952 bytes
const SIGNATURE_BYTES = 3309;

/** Raw (FIPS 204) public key bytes, hex: what core's key flags and manifests hold. */
function rawPublicHex(publicKey) {
  return Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url").toString("hex");
}

function loadOrGenerate(keyDir, log = console.log, file = "enclave_mldsa65.pem") {
  const priv = path.join(keyDir, file);
  let privateKey;
  if (fs.existsSync(priv)) privateKey = crypto.createPrivateKey(fs.readFileSync(priv, "utf8"));
  else {
    ({ privateKey } = crypto.generateKeyPairSync("ml-dsa-65"));
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    log(`Generated the enclave's ML-DSA-65 key ${file} -- this only happens once, ever.`);
  }
  if (privateKey.asymmetricKeyType !== "ml-dsa-65") throw new Error(`${file} is not an ML-DSA-65 key`);
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey, publicKeyHex: rawPublicHex(publicKey) };
}

/** The 32-byte root seed for HKDF derivations (see the header). */
function rootSeed(keyDir, log = console.log) {
  const legacy = path.join(keyDir, "enclave_ed25519.pem");
  if (fs.existsSync(legacy)) return crypto.createPrivateKey(fs.readFileSync(legacy, "utf8")).export({ format: "der", type: "pkcs8" }).subarray(-32);
  const file = path.join(keyDir, "enclave_root_seed.hex");
  if (fs.existsSync(file)) {
    const seed = Buffer.from(fs.readFileSync(file, "utf8").trim(), "hex");
    if (seed.length !== 32) throw new Error("enclave_root_seed.hex must hold 32 bytes in hex");
    return seed;
  }
  const seed = crypto.randomBytes(32);
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, seed.toString("hex") + "\n", { mode: 0o600, flag: "wx" });
  log("Generated the enclave's root seed -- this only happens once, ever.");
  return seed;
}

/** An ML-DSA-65 public key from its raw hex form; `what` names it in the error. */
function publicKeyFromHex(hex, what = "key") {
  if (!PUB_HEX.test(hex || "")) throw new Error(`${what} must be a 1952-byte ML-DSA-65 key in hex`);
  return crypto.createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
}

/** Whether `signature` (bytes, or base64/hex text per `encoding`) is a valid ML-DSA-65 signature. */
function verify(publicKey, message, signature, encoding = "base64") {
  try {
    const sig = Buffer.isBuffer(signature) ? signature : Buffer.from(String(signature || ""), encoding);
    return Boolean(publicKey) && sig.length === SIGNATURE_BYTES && crypto.verify(null, Buffer.from(message), publicKey, sig);
  } catch { return false; }
}

/** Same key? (KeyObjects, by raw public bytes.) */
function sameKey(a, b) {
  return Boolean(a && b) && rawPublicHex(a) === rawPublicHex(b);
}

module.exports = { PUB_HEX, SIGNATURE_BYTES, rawPublicHex, loadOrGenerate, rootSeed, publicKeyFromHex, verify, sameKey };
