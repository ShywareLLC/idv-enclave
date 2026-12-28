"use strict";

// Which "tenant/core/id" scopes the enclave attests, by the tenant's on-chain
// identity provider and by the path asking (the evidence it holds):
//
//   via "didit"   (POST /attest: a device enrolled from a Didit verification)
//     didit tenants    voting polls, store, chat and cam entries, "<tenant>/notes/receive"
//                      (a wire notes receive address) and "<tenant>/recovery/holder"
//     identus tenants  "<tenant>/recovery/holder" only: Didit re-verification
//                      is how a holder gets a credential re-issued
//   via "identus" (POST /identus/attest: a verified credential presentation)
//     identus tenants  voting polls, store and chat entries and "<tenant>/notes/receive"
//   via "wallet"  (POST /enroll/wallet: the wallet signed the enrollment)
//     wallet tenants   voting polls, store/chat/wire entries, "<tenant>/notes/receive", and
//                      "<tenant>/recovery/holder" (the holder_ref a grant names)
//   via "oidc"    (POST /enroll/oidc: the account's ID token, from the tenant's
//                  auth.oidc sign-in, which the enclave verified)
//     none tenants     voting polls, store, chat and cam entries, "<tenant>/notes/receive" and
//                      "<tenant>/recovery/holder" (one entry per account, not per person)
//
// No path attests another provider's working scopes, so a person enrolled one
// way cannot hold a second entry in a scope through the other.
const RECOVERY = (core, id) => core === "recovery" && id === "holder";
const RECEIVE = (core, id) => core === "notes" && id === "receive";
// "<tenant>/membership/<commitment>": one device's registration in the member
// registry zk polls prove membership in (membershipPublication.cjs), scoped to
// its commitment. Sign-in tenants register too: a config chooses its identity
// source, and sign-in can anchor any core.
const REGISTRY = (core, id) => core === "membership" && /^[0-9a-f]{64}$/.test(id);
const POLICY = {
  didit: {
    didit: (core, id) => ["voting", "store", "chat", "cam"].includes(core) || RECEIVE(core, id) || RECOVERY(core, id) || REGISTRY(core, id),
    identus: RECOVERY,
  },
  identus: {
    identus: (core, id) => ["voting", "store", "chat"].includes(core) || RECEIVE(core, id) || REGISTRY(core, id),
  },
  wallet: {
    wallet: (core, id) => ["voting", "store", "chat", "wire"].includes(core) || RECEIVE(core, id) || RECOVERY(core, id) || REGISTRY(core, id),
  },
  oidc: {
    none: (core, id) => ["voting", "store", "chat", "cam"].includes(core) || RECEIVE(core, id) || RECOVERY(core, id) || REGISTRY(core, id),
  },
};
const CORES = ["store", "chat", "recovery", "voting", "notes", "cam", "membership"];

function scopeAllowed(provider, core, id, via = "didit") {
  const byPath = Object.hasOwn(POLICY, via) ? POLICY[via] : null;
  return Boolean(byPath && typeof provider === "string" && Object.hasOwn(byPath, provider) && byPath[provider](core, id));
}

module.exports = { scopeAllowed, CORES };
