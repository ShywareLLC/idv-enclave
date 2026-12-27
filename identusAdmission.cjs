"use strict";

// identusAdmission.cjs -- what /identus/attest requires besides a verified
// presentation (identusProvider.cjs):
//
//   tenantDevice: the device is Didit-enrolled for this tenant (its user id
//     carries the tenant's prefix, so the tenant's own Didit application
//     approved it) and proves its device credential for this exact request,
//     as /attest does. Returns the person's document key, or null.
//   provenDocument: the same proof without the prefix: /attest's rule, for
//     /entry/owner (it answers only what /attest would compute for the device).
//   credentialIsTheirs: the credential's holder_ref is this person's
//     identity_hash for "<tenant>/recovery/holder", the scope the tenant's
//     issuer keyed the credential to (SDK credentialRecovery).
//
//   createChallengeStore: what each proof request's random challenge stands
//     for (tenant, scope, device key), kept only here and deleted once used or
//     after 15 minutes. The tenant's agent sees just the random value, so its
//     records can't be matched to a key on the ledger or to a poll.
//
// So new devices are approved by Didit, as on every tenant, and the
// credential only says the organization admits this person.

const crypto = require("node:crypto");
const g = require("./voteShareGrants.cjs");
const { identityHashOf } = require("./identityHash.cjs");

function tenantDevice(db, tenant, body, nowMs = Date.now()) {
  const user_id = body?.user_id;
  if (typeof user_id !== "string" || !g.UID.test(user_id) || !user_id.startsWith(`${tenant}:`)) return null;
  return provenDocument(db, body, nowMs);
}

// provenDocument: the device proves its Didit credential for this exact request
// (as /attest: any Didit-enrolled device, whichever tenant's application approved
// it); returns the person's document key, or null.
function provenDocument(db, body, nowMs = Date.now()) {
  const { user_id, device_id, voter_pub_key, scope, timestamp, mac, identity_key } = body || {};
  if (typeof user_id !== "string" || !g.UID.test(user_id)) return null;
  if (typeof device_id !== "string" || !g.DEVICE_ID.test(device_id) || typeof mac !== "string" || !g.MAC_HEX.test(mac)) return null;
  if (typeof identity_key !== "string" || !g.KEY_HEX.test(identity_key) || typeof voter_pub_key !== "string" || !g.PUB_HEX.test(voter_pub_key)) return null;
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

const CHALLENGE_TTL_MS = 15 * 60 * 1000;

function createChallengeStore(db, now = () => Date.now()) {
  db.exec(`CREATE TABLE IF NOT EXISTS identus_challenges (
    presentation_id TEXT PRIMARY KEY, challenge TEXT NOT NULL, tenant TEXT NOT NULL,
    scope TEXT NOT NULL, voter_pub_key TEXT NOT NULL, created_at INTEGER NOT NULL)`);
  const prune = () => db.prepare("DELETE FROM identus_challenges WHERE created_at < ?").run(now() - CHALLENGE_TTL_MS);
  return {
    put({ presentationId, challenge, tenant, scope, voterPubKey }) {
      prune();
      db.prepare("INSERT OR REPLACE INTO identus_challenges VALUES (?,?,?,?,?,?)").run(presentationId, challenge, tenant, scope, voterPubKey, now());
    },
    /** The challenge for this request, or null if it was issued for another tenant, scope or key, or has expired. */
    get({ presentationId, tenant, scope, voterPubKey }) {
      prune();
      const row = db.prepare("SELECT * FROM identus_challenges WHERE presentation_id = ?").get(presentationId);
      if (!row || row.tenant !== tenant || row.scope !== scope || row.voter_pub_key !== voterPubKey) return null;
      return row.challenge;
    },
    drop(presentationId) {
      db.prepare("DELETE FROM identus_challenges WHERE presentation_id = ?").run(presentationId);
    },
  };
}

module.exports = { tenantDevice, provenDocument, credentialIsTheirs, createChallengeStore, CHALLENGE_TTL_MS };
