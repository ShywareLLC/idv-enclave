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

const rawToKey = (hex) => crypto.createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });

test("the ML-DSA-65 key is made once and kept", { skip: !pq.supported() && "Node without ML-DSA" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-"));
  const first = pq.loadOrGenerate(dir, () => {});
  const again = pq.loadOrGenerate(dir, () => {});
  assert.equal(first.publicKeyHex, again.publicKeyHex);
  assert.equal(Buffer.from(first.publicKeyHex, "hex").length, 1952);
  assert.equal((fs.statSync(path.join(dir, "enclave_mldsa65.pem")).mode & 0o777), 0o600);
});

test("releases carry both signatures over the same message", { skip: !pq.supported() && "Node without ML-DSA" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-"));
  const key = pq.loadOrGenerate(dir, () => {});
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const release = { contract: "shyvoting-separated-release-v1", poll_id: "p" };
  const signed = signSeparatedRelease(release, privateKey, key);
  const message = crypto.createHash("sha256").update("shyvoting-separated-release-v1\0").update(JSON.stringify(release)).digest();
  assert.ok(crypto.verify(null, message, publicKey, Buffer.from(signed.signature, "base64")));
  const pqSig = Buffer.from(signed.signature_pq, "base64");
  assert.equal(pqSig.length, 3309);
  assert.ok(crypto.verify(null, message, rawToKey(key.publicKeyHex), pqSig), "verifies with the published raw key");
  const two = signTwoListRelease("store", { contract: "x", scoping_id: "b" }, privateKey, key);
  assert.ok(two.signature_pq);
});

test("without a post-quantum key a release is Ed25519-only, as before", () => {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const signed = signSeparatedRelease({ poll_id: "p" }, privateKey);
  assert.equal(signed.signature_pq, undefined);
  assert.deepEqual(Object.keys(signed).sort(), ["data", "signature", "type"]);
});

test("each role has its own ML-DSA-65 key (release authority, poll operator)", { skip: !pq.supported() && "Node without ML-DSA" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-"));
  const release = pq.loadOrGenerate(dir, () => {});
  const poll = pq.loadOrGenerate(dir, () => {}, "poll_mldsa65.pem");
  assert.notEqual(release.publicKeyHex, poll.publicKeyHex);
  assert.equal(pq.loadOrGenerate(dir, () => {}, "poll_mldsa65.pem").publicKeyHex, poll.publicKeyHex);
  const msg = Buffer.from("shyware-poll-delete:v1:p", "utf8");
  assert.ok(crypto.verify(null, msg, rawToKey(poll.publicKeyHex), Buffer.from(pq.signPq(poll, msg), "base64")));
});
