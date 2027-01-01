"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { relaunchMessage, signRelaunchNotice } = require("./relaunchNotice.cjs");

test("the relaunch message matches the witness's (core cmd/tsa-witness relaunch.go)", () => {
  const m = relaunchMessage({ old_chain_id: "qqx87qw8zef3", final_height: 369999, final_block_hash: "ab00", final_app_hash: "cd", new_chain_id: "newchain01", issued_at_unix: 1800000000 });
  assert.equal(m.toString("hex"), "d0f7475eba2519573f23c4023e5c0d7bc30afa1bb51b1780b2c1ec6b0b5c2b34");
});

test("a notice names a well-formed head and a different successor, and verifies under the operator key", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const head = { old_chain_id: "qqx87qw8zef3", final_height: 10, final_block_hash: "a".repeat(64), final_app_hash: "b".repeat(64), new_chain_id: "newchain01" };
  assert.equal(signRelaunchNotice({ ...head, new_chain_id: head.old_chain_id }, privateKey), null);
  assert.equal(signRelaunchNotice({ ...head, final_height: 0 }, privateKey), null);
  assert.equal(signRelaunchNotice({ ...head, final_app_hash: "xyz" }, privateKey), null);
  const n = signRelaunchNotice(head, privateKey, 1800000000000);
  assert.equal(n.final_block_hash, "A".repeat(64));
  assert.equal(n.issued_at_unix, 1800000000);
  assert.ok(crypto.verify(null, relaunchMessage(n), publicKey, Buffer.from(n.sig, "hex")));
});
