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
const SUSPEND_CONTRACT = "shyware-membership-suspend-v2";
const REINSTATE_CONTRACT = "shyware-membership-reinstate-v1";
const SUSPEND_REASONS = new Set(["owner", "tripwire", "fraud_metric", "devicecheck"]);
const MAX = 256;
const SUSPENDED_LEAF = "0".repeat(64);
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
  // The tree shows a suspended device as the suspended leaf; its commitment
  // is still registered.
  const leaves = new Set([...snapshot.leaves, ...(snapshot.suspended || [])]);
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

// Suspensions and reinstatements are signed over their exact JSON bytes and
// reach the chain through the person's device, so their keys are in sorted
// order: an app that re-encodes with sorted keys (iOS JSONSerialization
// .sortedKeys) sends the same bytes the gate signed.
//
// A suspension (core protocol/registry Suspend, tx 17 v2): the chosen
// devices stop counting until reinstated. Their commitments and their
// registrations' identity hashes stay in both lists (count-match holds, and
// no leaf is paired with its registration's identity hash on chain); the tree
// shows each as the suspended leaf, so earlier roots stop counting.
// Two triggers, one act: the person (reason "owner"; only this enclave can tell
// which registrations are theirs: memberOf(C) is the identity hash the
// person's registration of C would carry, "<tenant>/membership/<C>") or the
// relay's device memory (tripwire, fraud_metric, devicecheck) for a key bound
// here to a commitment. pick(C) chooses among the person's registrations.
function registryCommitments(snapshot) {
  if (!snapshot || !hex32(snapshot.root) || !Array.isArray(snapshot.leaves) || !Array.isArray(snapshot.members)) fail("Invalid registry snapshot");
  const suspended = new Set(snapshot.suspended || []);
  const registered = snapshot.leaves.filter((c) => c !== SUSPENDED_LEAF).concat([...suspended]);
  return { suspended, registered, members: new Set(snapshot.members) };
}

function buildMembershipSuspension({ snapshot, memberOf, pick, reason = "owner" }) {
  if (!SUSPEND_REASONS.has(reason)) fail("Unknown suspension reason");
  const { suspended, registered, members } = registryCommitments(snapshot);
  const commitments = registered.filter((c) => !suspended.has(c) && members.has(memberOf(c)) && pick(c));
  if (!commitments.length) fail("Nothing to suspend");
  if (commitments.length > MAX) fail("Too many registrations at once");
  return { commitments: commitments.sort(), contract: SUSPEND_CONTRACT, expected_root: snapshot.root, reason };
}

// The device-memory trigger: one bound leaf, the relay's reason.
function buildDeviceSuspension({ snapshot, commitment, reason }) {
  if (reason === "owner" || !SUSPEND_REASONS.has(reason)) fail("Unknown suspension reason");
  const { suspended, registered } = registryCommitments(snapshot);
  if (suspended.has(commitment)) fail("Already suspended");
  if (!registered.includes(commitment)) fail("Not registered");
  return { commitments: [commitment], contract: SUSPEND_CONTRACT, expected_root: snapshot.root, reason };
}

function signMembershipSuspension(suspension, privateKey) {
  const data = JSON.stringify(suspension);
  const message = crypto.createHash("sha256").update(SUSPEND_CONTRACT + "\0").update(data).digest();
  return { type: 17, data: suspension, signature: crypto.sign(null, message, privateKey).toString("base64") };
}

// A reinstatement (core protocol/registry Reinstate, tx 19): after the
// person's identity check, the gate signs their chosen suspended devices back;
// the tenant's RA co-signs the same message (reinstatementMessage) and the
// device posts {type: 19, data: {reinstatement, reconciliation_signature},
// signature}. Neither party alone puts a device back.
function reinstatementMessage(reinstatement) {
  const data = typeof reinstatement === "string" ? reinstatement : JSON.stringify(reinstatement);
  return crypto.createHash("sha256").update(REINSTATE_CONTRACT + "\0").update(data).digest();
}

function buildMembershipReinstatement({ snapshot, memberOf, pick }) {
  const { suspended, members } = registryCommitments(snapshot);
  const commitments = [...suspended].filter((c) => members.has(memberOf(c)) && pick(c));
  if (!commitments.length) fail("Nothing to reinstate");
  if (commitments.length > MAX) fail("Too many registrations at once");
  return { commitments: commitments.sort(), contract: REINSTATE_CONTRACT, expected_root: snapshot.root };
}

function signMembershipReinstatement(reinstatement, privateKey) {
  return { reinstatement, signature: crypto.sign(null, reinstatementMessage(reinstatement), privateKey).toString("base64") };
}

function signMembershipRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash("sha256").update(CONTRACT + "\0").update(data).digest();
  return { type: 16, data: release, signature: crypto.sign(null, message, privateKey).toString("base64") };
}

module.exports = { CONTRACT, SUSPEND_CONTRACT, REINSTATE_CONTRACT, SUSPEND_REASONS, SUSPENDED_LEAF, registrationMessage, canonicalCommitment,
  buildMembershipRelease, signMembershipRelease, buildMembershipSuspension, buildDeviceSuspension, signMembershipSuspension,
  reinstatementMessage, buildMembershipReinstatement, signMembershipReinstatement, admissionFailureCode };
