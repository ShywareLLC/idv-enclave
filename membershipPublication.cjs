"use strict";

// The member registry's gate (core domain/state/membership.go, tx 16).
//
// A device registers once, after its IDV scan: it makes a secret s that never
// leaves it and sends the commitment C = H(s || 1 || 1) with a key this
// enclave attested for the registry scope ("~membership" on a dedicated
// chain, "<tenant>/membership/registry" on a shared one). The release lists
// the new commitments (List 1) and the registrants' identity hashes (List 2),
// each sorted, equal in number. zk polls' casts then prove membership in zero
// knowledge; this enclave never sees s, so it can't cast as a member.
//
// A device that lost s registers a replacement: the reconciling authority
// (which kept identity_hash -> C when the first registration was queued)
// names the old commitment and signs {old, new}; this enclave checks the
// identity and adds its own signature. The chain needs both.
//
// Envelopes: {op: "register" | "replace", data: {scoping_id: "registry",
// commitment, voter_pub_key, voter_sig, identity_hash, idv_attestation_sig,
// submission_nonce, beacon_block_hash, beacon_block_height}}; a replacement
// also carries replacement: {payload, reconciliation_signature} (base64).

const crypto = require("node:crypto");
const pq = require("./pqKey.cjs");
const { enrollmentMessage } = require("./separatedPublication.cjs");

const CONTRACT = "shyware-membership-release-v1";
const REPLACE = "shyware-membership-replace-v1";
const MAX = 256;
// KoalaBear's modulus: a commitment is 8 canonical field elements (u32 LE).
const P = 0x7f000001;

const hex32 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const fail = (message) => { throw new Error(message); };
const signatureBytes = (v) => Buffer.from(String(v || ""), /^[0-9a-f]{6618}$/.test(String(v || "")) ? "hex" : "base64");

function canonicalCommitment(v) {
  if (!hex32(v)) return false;
  const b = Buffer.from(v, "hex");
  for (let i = 0; i < 32; i += 4) if (b.readUInt32LE(i) >= P) return false;
  return true;
}

// What the device signs: the registration's nonce and commitment.
function registrationMessage(op, nonce, commitment) {
  return `membership-${op}:${nonce}:${commitment}`;
}

function replaceDigest(domain, payloadB64) {
  return crypto.createHash("sha256").update(domain + "\0" + payloadB64).digest();
}

function replacePayload(oldCommitment, newCommitment) {
  return Buffer.from(JSON.stringify({ contract: REPLACE, old: oldCommitment, new: newCommitment })).toString("base64");
}

function admissionFailureCode(error) {
  const codes = {
    "Unsupported admission envelope": "invalid_envelope",
    "Invalid commitment": "invalid_commitment",
    "Invalid enrollment identity or device key": "invalid_device_key",
    "Invalid nonce or stale ledger beacon": "invalid_or_expired_beacon",
    "Invalid voter device signature": "invalid_device_signature",
    "Invalid enrollment authority signature": "invalid_enrollment_signature",
    "Already registered": "already_registered",
    "Commitment already registered": "duplicate_commitment",
    "Not registered": "not_registered",
    "Invalid replacement approval": "invalid_replacement",
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : "admission_rejected";
}

/**
 * @param {object} o
 * @param {{root: string, leaves: string[], members: string[]}} o.snapshot the ledger's /membership
 * @param {object[]} o.submissions
 * @param {KeyObject} o.authorityPublicKey this enclave's ML-DSA-65 key (enrollments)
 * @param {KeyObject} o.authorityPrivateKey the same key's private half (replacement identity signatures)
 * @param {KeyObject|null} o.reconcileKey the reconciling authority's key (replacements)
 * @param {object} o.beacons height -> block hash
 * @param {string} o.enrollmentScope
 */
function buildMembershipRelease({ snapshot, submissions, authorityPublicKey, authorityPrivateKey, reconcileKey, beacons, enrollmentScope }) {
  if (!snapshot || !hex32(snapshot.root) || !Array.isArray(snapshot.leaves) || !Array.isArray(snapshot.members)) fail("Invalid registry snapshot");
  if (!Array.isArray(submissions) || !submissions.length || submissions.length > MAX) fail("Invalid admission batch");
  const leaves = new Set(snapshot.leaves);
  const members = new Set(snapshot.members);
  const commitments = [], newMembers = [], replacements = [];
  const touched = new Set();
  for (const [index, envelope] of submissions.entries()) {
    try {
      const op = envelope?.op, data = envelope?.data;
      if (!["register", "replace"].includes(op) || !data || data.scoping_id !== "registry") fail("Unsupported admission envelope");
      if (!canonicalCommitment(data.commitment)) fail("Invalid commitment");
      if (!pq.PUB_HEX.test(String(data.voter_pub_key || "")) || !hex32(data.identity_hash)) fail("Invalid enrollment identity or device key");
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail("Invalid nonce or stale ledger beacon");
      if (!pq.verify(pq.publicKeyFromHex(data.voter_pub_key), registrationMessage(op, data.submission_nonce, data.commitment), data.voter_sig)) fail("Invalid voter device signature");
      if (!pq.verify(authorityPublicKey, enrollmentMessage(data.voter_pub_key, enrollmentScope, data.identity_hash), signatureBytes(data.idv_attestation_sig))) fail("Invalid enrollment authority signature");
      if (leaves.has(data.commitment)) fail("Commitment already registered");
      if (touched.has(data.identity_hash)) fail("Already registered");
      if (op === "register") {
        if (members.has(data.identity_hash)) fail("Already registered");
        commitments.push(data.commitment);
        newMembers.push(data.identity_hash);
      } else {
        if (!members.has(data.identity_hash)) fail("Not registered");
        const r = data.replacement || {};
        let body;
        try { body = JSON.parse(Buffer.from(String(r.payload || ""), "base64").toString("utf8")); } catch { fail("Invalid replacement approval"); }
        if (!reconcileKey || body?.contract !== REPLACE || body.new !== data.commitment || !leaves.has(body.old) ||
            r.payload !== replacePayload(body.old, body.new) ||
            !pq.verify(reconcileKey, replaceDigest(REPLACE, r.payload), Buffer.from(String(r.reconciliation_signature || ""), "base64"))) fail("Invalid replacement approval");
        replacements.push({ old: body.old, new: body.new, recovery: { payload: r.payload,
          identity_signature: crypto.sign(null, replaceDigest(REPLACE + "-identity", r.payload), authorityPrivateKey).toString("base64"),
          reconciliation_signature: r.reconciliation_signature } });
        leaves.delete(body.old);
      }
      leaves.add(data.commitment);
      touched.add(data.identity_hash);
    } catch (error) { error.submissionIndex = index; throw error; }
  }
  return {
    contract: CONTRACT, expected_root: snapshot.root,
    commitments: commitments.sort(), members: newMembers.sort(),
    ...(replacements.length ? { replacements } : {}),
  };
}

function signMembershipRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash("sha256").update(CONTRACT + "\0").update(data).digest();
  return { type: 16, data: release, signature: crypto.sign(null, message, privateKey).toString("base64") };
}

module.exports = { CONTRACT, REPLACE, registrationMessage, replacePayload, replaceDigest, canonicalCommitment, buildMembershipRelease, signMembershipRelease, admissionFailureCode };
