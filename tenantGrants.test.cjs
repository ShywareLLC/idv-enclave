const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { signGrant, grantDigest, grantFor } = require("./tenantGrants.cjs");

// A tenant authority key is ML-DSA-65: a grant verifies under the key it
// names, only if that key is one of the tenant's authority keys.
test("a grant is one ML-DSA-65 signature by a tenant authority key", () => {
  const authority = crypto.generateKeyPairSync("ml-dsa-65"), other = crypto.generateKeyPairSync("ml-dsa-65");
  const now = 1_800_000_000;
  const grant = signGrant({ tenant: "bigglom", scope: "bigglom/voting/p", holder_ref: "a".repeat(64), exp: now + 60 }, authority.privateKey);
  assert.equal(grant.authority_key.length, 3904);
  const opts = { tenant: "bigglom", scope: "bigglom/voting/p", authorityKeys: [grant.authority_key], weighted: false, now };
  assert.doesNotThrow(() => grantFor(grant, opts));
  const forged = { ...grant, signature: crypto.sign(null, grantDigest(grant.payload), other.privateKey).toString("hex") };
  assert.throws(() => grantFor(forged, opts), /Invalid grant signature/);
  const stranger = signGrant({ tenant: "bigglom", scope: "bigglom/voting/p", holder_ref: "a".repeat(64), exp: now + 60 }, other.privateKey);
  assert.throws(() => grantFor(stranger, opts), /isn't signed by this tenant's authority/);
  assert.throws(() => grantFor({ ...grant, payload: { ...grant.payload, scope: "bigglom/voting/q" } }, opts), /Invalid grant signature/);
});
