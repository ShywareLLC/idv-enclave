"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { accountTag, accountBindingMessage, accountBinding, diditUid } = require("./accountBinding.cjs");
const { enrollAccount } = require("./oidcEnrollment.cjs");
require("./identityHash.cjs").configureIdentityHash(Buffer.alloc(32, 9));

const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
const C = "ab".repeat(32);

test("a membership enrollment names its account by the consumer's tag, signed; other scopes don't", () => {
  const scope = `keybox/membership/${C}`;
  const b = accountBinding(scope, "cd".repeat(32), "alice", privateKey);
  assert.equal(b.account_tag, crypto.createHash("sha256").update("shyware-web-session-account-v1\0keybox\0alice").digest("base64url"));
  assert.equal(b.account_tag, accountTag("keybox", "alice"));
  assert.ok(crypto.verify(null, accountBindingMessage(scope, "cd".repeat(32), b.account_tag), publicKey, Buffer.from(b.account_sig, "base64")));
  assert.deepEqual(accountBinding("keybox/store/vault-1", "cd".repeat(32), "alice", privateKey), {});
  assert.equal(diditUid("oneway-wiki:abc-123"), "abc-123");
  assert.equal(diditUid("abc"), "abc");
});

test("the sign-in enrollment of a registration carries the binding", () => {
  const pub = require("./pqKey.cjs");
  const { publicKey: dk } = crypto.generateKeyPairSync("ml-dsa-65");
  const devicePub = dk.export({ format: "raw-public" }).toString("hex");
  const out = enrollAccount({ scope: `keybox/membership/${C}`, device_pub_key: devicePub }, { issuer: "https://issuer.example", sub: "alice" }, privateKey);
  assert.equal(out.account_tag, accountTag("keybox", "alice"));
  assert.ok(crypto.verify(null, accountBindingMessage(`keybox/membership/${C}`, out.identity_hash, out.account_tag), publicKey, Buffer.from(out.account_sig, "base64")));
  const store = enrollAccount({ scope: "keybox/store/vault-1", device_pub_key: devicePub }, { issuer: "https://issuer.example", sub: "alice" }, privateKey);
  assert.equal(store.account_tag, undefined);
  assert.ok(pub);
});
