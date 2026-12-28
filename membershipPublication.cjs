"use strict";

// The member registry's gate (core domain/state/membership.go, tx 16).
//
// Each device registers after its own IDV scan, its empty vote: it makes a
// secret s that never leaves it and sends the commitment C = H(s || 1 || 1)
// with a key this enclave attested for that registration's own scope
// ("~membership:<C>" on a dedicated chain, "<tenant>/membership/<C>" on a
// shared one), so a person's registrations share no identity hash. The
// release lists the new commitments (List 1) and the registrations' identity
// hashes (List 2), each sorted, equal in number. zk polls' casts then prove
// membership in zero knowledge; this enclave never sees s, so it can't cast
// as a registered device. A person may register every device they use; one
// vote per person per poll is the poll's own List 2 rule.
//
// Envelopes: {op: "register", data: {scoping_id: "registry", commitment,
// voter_pub_key, voter_sig, identity_hash, idv_attestation_sig,
// submission_nonce, beacon_block_hash, beacon_block_height}}.

const crypto = require("node:crypto");
const pq = require("./pqKey.cjs");
const { enrollmentMessage } = require("./separatedPublication.cjs");

const CONTRACT = "shyware-membership-release-v1";
const SUSPEND_CONTRACT = "shyware-membership-suspend-v1";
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
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : "admission_rejected";
}

/**
 * @param {object} o
 * @param {{root: string, leaves: string[], members: string[]}} o.snapshot the ledger's /membership
 * @param {object[]} o.submissions
 * @param {KeyObject} o.authorityPublicKey this enclave's ML-DSA-65 key (enrollments)
 * @param {object} o.beacons height -> block hash
 * @param {(commitment: string) => string} o.enrollmentScope each registration's attested scope
 */
function buildMembershipRelease({ snapshot, submissions, authorityPublicKey, beacons, enrollmentScope }) {
  if (!snapshot || !hex32(snapshot.root) || !Array.isArray(snapshot.leaves) || !Array.isArray(snapshot.members)) fail("Invalid registry snapshot");
  if (!Array.isArray(submissions) || !submissions.length || submissions.length > MAX) fail("Invalid admission batch");
  const leaves = new Set(snapshot.leaves);
  const members = new Set(snapshot.members);
  const commitments = [], newMembers = [];
  for (const [index, envelope] of submissions.entries()) {
    try {
      const op = envelope?.op, data = envelope?.data;
      if (op !== "register" || !data || data.scoping_id !== "registry") fail("Unsupported admission envelope");
      if (!canonicalCommitment(data.commitment)) fail("Invalid commitment");
      if (!pq.PUB_HEX.test(String(data.voter_pub_key || "")) || !hex32(data.identity_hash)) fail("Invalid enrollment identity or device key");
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail("Invalid nonce or stale ledger beacon");
      if (!pq.verify(pq.publicKeyFromHex(data.voter_pub_key), registrationMessage(op, data.submission_nonce, data.commitment), data.voter_sig)) fail("Invalid voter device signature");
      if (!pq.verify(authorityPublicKey, enrollmentMessage(data.voter_pub_key, enrollmentScope(data.commitment), data.identity_hash), signatureBytes(data.idv_attestation_sig))) fail("Invalid enrollment authority signature");
      if (leaves.has(data.commitment)) fail("Commitment already registered");
      if (members.has(data.identity_hash)) fail("Already registered");
      commitments.push(data.commitment);
      newMembers.push(data.identity_hash);
      leaves.add(data.commitment);
      members.add(data.identity_hash);
    } catch (error) { error.submissionIndex = index; throw error; }
  }
  return { contract: CONTRACT, expected_root: snapshot.root, commitments: commitments.sort(), members: newMembers.sort() };
}

// A suspension (core protocol/registry Suspend, tx 17): the person's chosen
// registrations leave both lists. Only this enclave can tell which are theirs:
// memberOf(C) is the identity hash the person's registration of C would carry
// ("<tenant>/membership/<C>"), and a registration is theirs when the registry
// lists both. pick(C) chooses among them (suspend these, or all but these).
function buildMembershipSuspension({ snapshot, memberOf, pick }) {
  if (!snapshot || !hex32(snapshot.root) || !Array.isArray(snapshot.leaves) || !Array.isArray(snapshot.members)) fail("Invalid registry snapshot");
  const members = new Set(snapshot.members);
  const commitments = [], suspended = [];
  for (const c of snapshot.leaves) {
    const m = memberOf(c);
    if (members.has(m) && pick(c)) { commitments.push(c); suspended.push(m); }
  }
  if (!commitments.length) fail("Nothing to suspend");
  if (commitments.length > MAX) fail("Too many registrations at once");
  return { contract: SUSPEND_CONTRACT, expected_root: snapshot.root, commitments: commitments.sort(), members: suspended.sort() };
}

function signMembershipSuspension(suspension, privateKey) {
  const data = JSON.stringify(suspension);
  const message = crypto.createHash("sha256").update(SUSPEND_CONTRACT + "\0").update(data).digest();
  return { type: 17, data: suspension, signature: crypto.sign(null, message, privateKey).toString("base64") };
}

function signMembershipRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash("sha256").update(CONTRACT + "\0").update(data).digest();
  return { type: 16, data: release, signature: crypto.sign(null, message, privateKey).toString("base64") };
}

module.exports = { CONTRACT, SUSPEND_CONTRACT, registrationMessage, canonicalCommitment, buildMembershipRelease, signMembershipRelease,
  buildMembershipSuspension, signMembershipSuspension, admissionFailureCode };
