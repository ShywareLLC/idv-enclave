"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createDiditKeys, parseTenantSecrets } = require("./diditKeys.cjs");

test("a consumer's user id selects that consumer's Didit key; Thumbprint ids keep the default", () => {
  const k = createDiditKeys({ defaultKey: "thumb", tenantKeys: { "vaults-biz": "vb", "bigglom-com": "bg" } });
  assert.equal(k.keyFor("Ab3xYz09FirebaseUid12345678"), "thumb");
  assert.equal(k.keyFor(undefined), "thumb");
  assert.equal(k.keyFor("vaults-biz:uid1"), "vb");
  assert.equal(k.keyFor("bigglom-com:uid2"), "bg");
});

test("a prefixed id for a tenant with no key is refused, never read with another key", () => {
  const k = createDiditKeys({ defaultKey: "thumb", tenantKeys: { "vaults-biz": "vb" } });
  assert.throws(() => k.keyFor("book-com:uid"), { code: "tenant_unconfigured" });
  assert.throws(() => k.keyFor("constructor:uid"), { code: "tenant_unconfigured" });
});

test("tenant secrets parse from the env spec", () => {
  assert.deepEqual(parseTenantSecrets("vaults-biz=ocid1.a, bigglom-com=ocid1.b"), { "vaults-biz": "ocid1.a", "bigglom-com": "ocid1.b" });
  assert.deepEqual(parseTenantSecrets(""), {});
  assert.throws(() => parseTenantSecrets("Bad=ocid"));
  assert.throws(() => parseTenantSecrets("vaults-biz"));
});
