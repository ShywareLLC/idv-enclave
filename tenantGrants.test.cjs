const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { signGrant, grantDigest, grantFor } = require("./tenantGrants.cjs");
const { rawPublicHex } = require("./pqKey.cjs");

// A tenant authority key with an ML-DSA-65 partner signs grants with both
// keys; without a partner Ed25519 alone stays valid.
test("a grant by a key with a post-quantum partner needs both signatures", () => {
  const ed = crypto.generateKeyPairSync("ed25519"), pq = crypto.generateKeyPairSync("ml-dsa-65"), other = crypto.generateKeyPairSync("ml-dsa-65");
  const now = 1_800_000_000;
  const grant = signGrant({ tenant: "bigglom", scope: "bigglom/voting/p", holder_ref: "a".repeat(64), exp: now + 60 }, ed.privateKey);
  const keys = [grant.authority_key], partners = [rawPublicHex(pq.publicKey)];
  const opts = { tenant: "bigglom", scope: "bigglom/voting/p", authorityKeys: keys, weighted: false, now };
  assert.doesNotThrow(() => grantFor(grant, opts), "no partner: Ed25519 alone");
  assert.throws(() => grantFor(grant, { ...opts, authorityKeysPq: partners }), /post-quantum/, "partner named, PQ signature missing");
  const hybrid = { ...grant, signature_pq: crypto.sign(null, grantDigest(grant.payload), pq.privateKey).toString("base64") };
  assert.doesNotThrow(() => grantFor(hybrid, { ...opts, authorityKeysPq: partners }));
  const wrong = { ...grant, signature_pq: crypto.sign(null, grantDigest(grant.payload), other.privateKey).toString("base64") };
  assert.throws(() => grantFor(wrong, { ...opts, authorityKeysPq: partners }), /post-quantum/);
  assert.throws(() => grantFor(wrong, opts), /post-quantum/, "a present PQ signature is always checked");
});
