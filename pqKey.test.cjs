"use strict";
const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const pq = require("./pqKey.cjs");
const { signSeparatedRelease } = require("./separatedPublication.cjs");
const { signTwoListRelease } = require("./twoListPublication.cjs");

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "pq-"));

test("the ML-DSA-65 key is made once and kept", () => {
  const dir = tmp();
  const first = pq.loadOrGenerate(dir, () => {});
  const again = pq.loadOrGenerate(dir, () => {});
  assert.equal(first.publicKeyHex, again.publicKeyHex);
  assert.match(first.publicKeyHex, pq.PUB_HEX);
  assert.equal(fs.statSync(path.join(dir, "enclave_mldsa65.pem")).mode & 0o777, 0o600);
});

test("a release carries one ML-DSA-65 signature and nothing else", () => {
  const key = pq.loadOrGenerate(tmp(), () => {});
  const signed = signSeparatedRelease({ contract: "shyvoting-separated-release-v1", scoping_id: "p" }, key.privateKey);
  assert.deepEqual(Object.keys(signed).sort(), ["data", "signature", "type"]);
  const message = crypto.createHash("sha256").update("shyvoting-separated-release-v1\0").update(JSON.stringify(signed.data)).digest();
  assert.ok(pq.verify(pq.publicKeyFromHex(key.publicKeyHex), message, signed.signature));
  const store = signTwoListRelease("store", { contract: "shystore-separated-release-v1" }, key.privateKey);
  assert.equal(store.signature_pq, undefined);
  assert.equal(Buffer.from(store.signature, "base64").length, pq.SIGNATURE_BYTES);
});

test("each role has its own ML-DSA-65 key (release authority, poll operator)", () => {
  const dir = tmp();
  const release = pq.loadOrGenerate(dir, () => {});
  const poll = pq.loadOrGenerate(dir, () => {}, "poll_mldsa65.pem");
  assert.notEqual(release.publicKeyHex, poll.publicKeyHex);
  assert.equal(pq.loadOrGenerate(dir, () => {}, "poll_mldsa65.pem").publicKeyHex, poll.publicKeyHex);
  const msg = Buffer.from("shyware-poll-close:v2:p:0");
  assert.ok(pq.verify(pq.publicKeyFromHex(poll.publicKeyHex), msg, crypto.sign(null, msg, poll.privateKey)));
  assert.equal(pq.verify(pq.publicKeyFromHex(release.publicKeyHex), msg, crypto.sign(null, msg, poll.privateKey)), false);
});

test("a key file of another algorithm is refused", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "enclave_mldsa65.pem"), crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }));
  assert.throws(() => pq.loadOrGenerate(dir, () => {}), /not an ML-DSA-65 key/);
});

test("the root seed: an existing enclave keeps its former key's seed; a new one makes its own once", () => {
  const legacyDir = tmp();
  const old = crypto.generateKeyPairSync("ed25519").privateKey;
  fs.writeFileSync(path.join(legacyDir, "enclave_ed25519.pem"), old.export({ type: "pkcs8", format: "pem" }));
  // The same 32 bytes the identity hash and OHTTP keys were derived from before.
  assert.deepEqual(pq.rootSeed(legacyDir, () => {}), old.export({ type: "pkcs8", format: "der" }).subarray(-32));
  const fresh = tmp();
  const seed = pq.rootSeed(fresh, () => {});
  assert.equal(seed.length, 32);
  assert.deepEqual(pq.rootSeed(fresh, () => {}), seed);
  assert.equal(fs.statSync(path.join(fresh, "enclave_root_seed.hex")).mode & 0o777, 0o600);
});

test("verify takes only ML-DSA-65-sized signatures", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const msg = Buffer.from("m");
  const sig = crypto.sign(null, msg, privateKey);
  assert.ok(pq.verify(publicKey, msg, sig));
  assert.ok(pq.verify(publicKey, msg, sig.toString("hex"), "hex"));
  assert.equal(pq.verify(publicKey, msg, Buffer.alloc(64)), false);
  assert.equal(pq.verify(null, msg, sig), false);
  assert.throws(() => pq.publicKeyFromHex("ab".repeat(32)), /ML-DSA-65/);
});
