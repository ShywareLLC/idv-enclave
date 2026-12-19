"use strict";

// Which "tenant/core/id" scopes the enclave attests, by the tenant's on-chain
// identity provider. A Didit verification yields the same identity_hash on
// any device, so Didit also backs recovery for providers that have none of
// their own (Identus holders re-verify to get a credential re-issued).
//   didit   -- store entries, and credential recovery
//   identus -- credential recovery only ("<tenant>/recovery/holder")
const RECOVERY = (core, id) => core === "recovery" && id === "holder";
const POLICY = {
  didit: (core, id) => core === "store" || RECOVERY(core, id),
  identus: RECOVERY,
};
const CORES = ["store", "recovery"];

function scopeAllowed(provider, core, id) {
  return typeof provider === "string" && Object.hasOwn(POLICY, provider) && POLICY[provider](core, id);
}

module.exports = { scopeAllowed, CORES };
