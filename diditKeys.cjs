"use strict";

// Which Didit application's API key reads a session. Each consumer has its own
// Didit application, and a session can be read only with its application's key.
// The consumer is the prefix of the session's user id: the SDK's
// mountDiditSessionRoute sets vendor_data.userId to "<tenant>:<uid>".
// Thumbprint's ids (Firebase uids) have no prefix and use the default key.
// A prefixed id whose tenant has no key here is refused rather than read with
// another application's key.

const TENANT = /^([a-z0-9][a-z0-9_-]{0,62}):./;

/** "vaults-biz=ocid1...,book-com=ocid1..." -> { "vaults-biz": "ocid1..." } */
function parseTenantSecrets(spec) {
  const out = {};
  for (const entry of String(spec || "").split(",").map((e) => e.trim()).filter(Boolean)) {
    const at = entry.indexOf("=");
    const tenant = entry.slice(0, at), ref = entry.slice(at + 1);
    if (at < 1 || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant) || !ref) throw new Error(`DIDIT_TENANT_SECRETS entry "${entry}" is not tenant=secret`);
    out[tenant] = ref;
  }
  return out;
}

function createDiditKeys({ defaultKey, tenantKeys = {} }) {
  const keys = new Map(Object.entries(tenantKeys));
  return {
    keyFor(userId) {
      const m = typeof userId === "string" ? TENANT.exec(userId) : null;
      if (!m) return defaultKey;
      if (!keys.has(m[1])) throw Object.assign(new Error(`No Didit application configured for tenant ${m[1]}`), { code: "tenant_unconfigured" });
      return keys.get(m[1]);
    },
    tenants: () => [...keys.keys()],
  };
}

module.exports = { createDiditKeys, parseTenantSecrets };
