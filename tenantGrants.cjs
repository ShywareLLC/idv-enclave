"use strict";
// Grants: a tenant's own authority deciding who may take part in a scope.
//
// A tenant that publishes governance.authority_keys in its on-chain manifest
// runs its own roles (an org's author and admins invite members and set their
// weights). The enclave doesn't know those roles; it checks only that one of
// the tenant's authority keys signed this grant, for this scope, recently, to
// this person's recovery identity (holder_ref). The grant then fixes the weight
// bound into the enrollment on a weighted poll.
//
// Wire form: { payload: {contract, tenant, org, holder_ref, role, weight?,
// scope, exp}, authority_key: hex Ed25519, signature: hex } over
// sha256("shyware-grant-v1\0" + canonical(payload)).
const crypto = require("crypto");

const GRANT_CONTRACT = "shyware-grant-v1";
const MAX_GRANT_SECONDS = 15 * 60;

function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}

function grantDigest(payload) {
  return crypto.createHash("sha256").update(GRANT_CONTRACT + "\0" + canonical(payload)).digest();
}

function edKey(hex) {
  return crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });
}

function signGrant(payload, privateKey) {
  const body = { contract: GRANT_CONTRACT, ...payload };
  const pub = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  return { payload: body, authority_key: pub, signature: crypto.sign(null, grantDigest(body), privateKey).toString("hex") };
}

// Returns the verified payload, or throws with a reason a member can act on.
// authorityKeysPq: the keys' ML-DSA-65 partners (manifest
// governance.authority_keys_pq, by index); a key with a partner signs with both
// keys (signature_pq, base64, over the same digest).
function grantFor(grant, { tenant, scope, authorityKeys, authorityKeysPq = [], weighted, now = Math.floor(Date.now() / 1000) }) {
  if (!grant || typeof grant !== "object" || !grant.payload || typeof grant.payload !== "object") throw new Error("This poll needs a grant from the tenant");
  const p = grant.payload;
  const key = String(grant.authority_key || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(key) || !authorityKeys.map((k) => String(k).toLowerCase()).includes(key)) throw new Error("The grant isn't signed by this tenant's authority");
  if (!/^[0-9a-f]{128}$/.test(String(grant.signature || ""))) throw new Error("Invalid grant signature");
  let ok = false;
  try { ok = crypto.verify(null, grantDigest(p), edKey(key), Buffer.from(grant.signature, "hex")); } catch { ok = false; }
  if (!ok) throw new Error("Invalid grant signature");
  const partner = String(authorityKeysPq[authorityKeys.map((k) => String(k).toLowerCase()).indexOf(key)] || "").toLowerCase();
  if (partner || grant.signature_pq !== undefined) {
    const pqk = require("./pqKey.cjs");
    let pqOk = false;
    try { pqOk = Boolean(partner) && pqk.verifyPq(pqk.publicKeyFromHex(partner), grantDigest(p), String(grant.signature_pq || "")); } catch { pqOk = false; }
    if (!pqOk) throw new Error("Invalid post-quantum grant signature");
  }
  if (p.contract !== GRANT_CONTRACT || p.tenant !== tenant || p.scope !== scope) throw new Error("The grant is for a different scope");
  if (!Number.isInteger(p.exp) || p.exp < now || p.exp > now + MAX_GRANT_SECONDS) throw new Error("The grant has expired; ask for a new one");
  if (typeof p.holder_ref !== "string" || !/^[0-9a-f]{64}$/.test(p.holder_ref)) throw new Error("The grant names no holder");
  if (weighted) {
    if (!Number.isInteger(p.weight) || p.weight < 1 || p.weight > 1_000_000) throw new Error("The grant carries no valid weight");
  } else if (p.weight !== undefined) {
    throw new Error("This poll isn't weighted");
  }
  return p;
}

module.exports = { GRANT_CONTRACT, MAX_GRANT_SECONDS, canonical, grantDigest, signGrant, grantFor };
