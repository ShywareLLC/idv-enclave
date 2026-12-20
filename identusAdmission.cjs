"use strict";

// identusAdmission.cjs -- what /identus/attest requires besides a verified
// presentation (identusProvider.cjs):
//
//   tenantDevice: the device is Didit-enrolled for this tenant (its user id
//     carries the tenant's prefix, so the tenant's own Didit application
//     approved it) and proves its device credential for this exact request,
//     as /attest does. Returns the person's document key, or null.
//   credentialIsTheirs: the credential's holder_ref is this person's
//     identity_hash for "<tenant>/recovery/holder", the scope the tenant's
//     issuer keyed the credential to (SDK credentialRecovery).
//
// So new devices are approved by Didit, as on every tenant, and the
// credential only says the organization admits this person.

const crypto = require("node:crypto");
const g = require("./voteShareGrants.cjs");
const { identityHashOf } = require("./identityHash.cjs");

function tenantDevice(db, tenant, body, nowMs = Date.now()) {
  const { user_id, device_id, voter_pub_key, scope, timestamp, mac, identity_key } = body || {};
  if (typeof user_id !== "string" || !g.UID.test(user_id) || !user_id.startsWith(`${tenant}:`)) return null;
  if (typeof device_id !== "string" || !g.DEVICE_ID.test(device_id) || typeof mac !== "string" || !g.MAC_HEX.test(mac)) return null;
  if (typeof identity_key !== "string" || !g.PUB_HEX.test(identity_key) || typeof voter_pub_key !== "string" || !g.PUB_HEX.test(voter_pub_key)) return null;
  if (typeof scope !== "string" || typeof timestamp !== "string") return null;
  const at = Date.parse(timestamp);
  if (!Number.isFinite(at) || Math.abs(nowMs - at) > g.MAX_SKEW_MS) return null;
  const device = g.provenDevice(db, user_id, device_id, g.ballotKeyRequestMessage(user_id, device_id, voter_pub_key, scope, timestamp).split("\n"), mac, nowMs);
  if (!device?.document_ct) return null;
  try { return g.openDocument(identity_key, device.document_ct); } catch { return null; }
}

function credentialIsTheirs(documentKey, tenant, holderRef) {
  const expected = Buffer.from(identityHashOf(documentKey, `${tenant}/recovery/holder`));
  const given = Buffer.from(String(holderRef || ""));
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

module.exports = { tenantDevice, credentialIsTheirs };
