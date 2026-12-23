"use strict";

// Which "tenant/core/id" scopes the enclave attests, by the tenant's on-chain
// identity provider and by the path asking (the evidence it holds):
//
//   via "didit"   (POST /attest: a device enrolled from a Didit verification)
//     didit tenants    voting polls, store entries, and "<tenant>/recovery/holder"
//     identus tenants  "<tenant>/recovery/holder" only: Didit re-verification
//                      is how a holder gets a credential re-issued
//   via "identus" (POST /identus/attest: a verified credential presentation)
//     identus tenants  voting polls and store entries
//   via "wallet"  (POST /enroll/wallet: the wallet signed the enrollment)
//     wallet tenants   voting polls, store/chat/wire entries, and
//                      "<tenant>/recovery/holder" (the holder_ref a grant names)
//
// No path attests another provider's working scopes, so a person enrolled one
// way cannot hold a second entry in a scope through the other.
const RECOVERY = (core, id) => core === "recovery" && id === "holder";
const POLICY = {
  didit: {
    didit: (core, id) => core === "voting" || core === "store" || RECOVERY(core, id),
    identus: RECOVERY,
  },
  identus: {
    identus: (core) => core === "voting" || core === "store",
  },
  wallet: {
    wallet: (core, id) => ["voting", "store", "chat", "wire"].includes(core) || RECOVERY(core, id),
  },
};
const CORES = ["store", "recovery", "voting"];

function scopeAllowed(provider, core, id, via = "didit") {
  const byPath = Object.hasOwn(POLICY, via) ? POLICY[via] : null;
  return Boolean(byPath && typeof provider === "string" && Object.hasOwn(byPath, provider) && byPath[provider](core, id));
}

module.exports = { scopeAllowed, CORES };
