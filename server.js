// populist-idv-enclave: independent IDV attestation service
//
// Runs on an AMD SEV-SNP confidential-computing instance. Given a Didit
// session_id + a device's per-poll voter_pub_key + a poll_id, this service
// independently confirms the session with Didit's real API (not trusting
// anything Populist's own backend claims) and, if genuinely Approved,
// signs sha256(voter_pub_key || poll_id) with a key generated inside this
// instance that never leaves it.
//
// What this achieves: Populist's own operators cannot forge an attestation
// for a fabricated registration, because they cannot fabricate a genuine
// Didit "Approved" response, and this service will not sign without one.
// Fresh SEV-SNP capture and AMD verification are implemented, but Oracle's
// current reports fail signature verification. Even a verified hardware
// report needs an accepted workload measurement to establish which code ran.
// The tenancy also doesn't support the Shielded Instance (measured
// boot/vTPM) bundle, so today's guarantee rests on: (a) SEV-SNP memory
// encryption protecting this process's memory from the host, and (b) the
// Didit API key being readable only by this specific instance's identity
// (OCI dynamic group scoped to this instance's OCID), not by Populist's
// own operators.
//
// This instance also writes the Didit webhook audit log (POST /audit-log)
// to OCI Object Storage using the same instance-principal identity used to
// fetch the Didit API key above -- no static cloud credential exists
// anywhere for this. See the audit-log section below for why that endpoint
// needs its own shared-secret auth, unlike /attest.

const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const Database = require("better-sqlite3");
// Secrets and objects by cloud (cloudAdapters.cjs): SECRETS_BACKEND oci|aws|gcp|env,
// STORAGE_BACKEND oci|s3. Defaults are OCI, as deployed.
const cloud = require("./cloudAdapters.cjs").fromEnv();

const KEY_DIR = "/etc/populist-idv-enclave";
const DB_PATH = path.join(KEY_DIR, "consumed-sessions.db");

// The default Didit key's secret reference for SECRETS_BACKEND (an OCID on OCI).
// DIDIT_SECRET_OCID is its earlier name.
const DIDIT_SECRET = process.env.DIDIT_SECRET || process.env.DIDIT_SECRET_OCID;
if (!DIDIT_SECRET) {
  console.error("DIDIT_SECRET env var is required");
  process.exit(1);
}

const AUDIT_LOG_SHARED_SECRET = process.env.AUDIT_LOG_SHARED_SECRET;
const AUDIT_LOG_NAMESPACE = process.env.AUDIT_LOG_NAMESPACE;
const AUDIT_LOG_BUCKET = process.env.AUDIT_LOG_BUCKET;
if (!AUDIT_LOG_SHARED_SECRET || !AUDIT_LOG_BUCKET || ((process.env.STORAGE_BACKEND || "oci") === "oci" && !AUDIT_LOG_NAMESPACE)) {
  console.error("AUDIT_LOG_SHARED_SECRET and AUDIT_LOG_BUCKET env vars are required (and AUDIT_LOG_NAMESPACE on OCI)");
  process.exit(1);
}

// POST /sign-poll-create has no independent third party to check against
// (unlike /attest, which self-authenticates via a genuine Didit Approved
// decision) -- so, like /audit-log, it needs its own shared secret.
const POLL_SIGNING_SHARED_SECRET = process.env.POLL_SIGNING_SHARED_SECRET;
if (!POLL_SIGNING_SHARED_SECRET) {
  console.error("POLL_SIGNING_SHARED_SECRET env var is required");
  process.exit(1);
}

// Used by /attest's replay-guard grace window (see below) to ask the relay
// whether a poll is still open before allowing a different key to take over
// an already-consumed (session_id, poll_id) slot. The enclave otherwise has
// no knowledge of poll state at all -- this is a new dependency, not a
// config tweak -- and is deliberately optional: if unset, the grace window
// simply never opens (today's permanent-lock behavior), rather than failing
// to start, since this isn't required for the enclave's core guarantee.
const RELAY_BASE_URL = process.env.RELAY_BASE_URL || null;
if (!RELAY_BASE_URL) {
  console.log("RELAY_BASE_URL not set -- /attest's replay-guard grace window is disabled (permanent per-poll lock on first key, as before).");
}

// Apple App Attest device-key store: durable, shared state a relay's own
// AppAttestKeyStore implementation reads/writes over HTTP (see
// ShywareLLC/core services/attest/verifier.go -- StoreKey/LoadKey). The
// enclave does NOT re-verify the App Attest attestation object itself; the
// relay's existing AppAttestVerifier already does the real cert-chain
// verification against Apple's root CA in Go, tested and working. This
// store's only job is to durably hold the already-verified public key
// somewhere with better survival properties than one relay process's
// memory -- same instance-principal identity as the audit log, but its own
// bucket (not a prefix in the audit-log bucket): device records must be
// deletable on de-registration, and the audit log's retention rule is
// deliberately WORM and must never end up covering something that needs to
// be deleted. Like /sign-poll-create and /audit-log, there is no
// independent third party to check a store/load request against, so this
// needs its own shared secret -- trusting that the caller (the relay) has
// already done the real cryptographic verification before calling here.
const DEVICE_KEY_SHARED_SECRET = process.env.DEVICE_KEY_SHARED_SECRET;
const DEVICE_KEY_BUCKET = process.env.DEVICE_KEY_BUCKET;
if (!DEVICE_KEY_SHARED_SECRET || !DEVICE_KEY_BUCKET) {
  console.error("DEVICE_KEY_SHARED_SECRET and DEVICE_KEY_BUCKET env vars are required");
  process.exit(1);
}

// -- Key material: generated once, on first boot, never transmitted ---------
// Every signature is ML-DSA-65 (FIPS 204; pqKey.cjs), one key per role:
//   enclave_mldsa65.pem  attestations (idv_attestation_sig), releases, recovery
//                        approvals, eligibility co-signatures, audit heads,
//                        stamps: what core takes as the identity / release
//                        authority key (--idv-pubkey, issuer_pubkey_hex).
//   poll_mldsa65.pem     the poll operator (--operator-pubkey), kept apart so
//                        each key's exposure is scoped to one capability.
// The root seed is HKDF input only (identity hashes, OHTTP keys); it signs nothing.
const pqKey = require("./pqKey.cjs");
const SIGNING_KEY = pqKey.loadOrGenerate(KEY_DIR);
const PRIVATE_KEY_OBJ = SIGNING_KEY.privateKey;
const PUBLIC_KEY_OBJ = SIGNING_KEY.publicKey;
const PUBLIC_KEY_HEX = SIGNING_KEY.publicKeyHex;
const ROOT_SEED = pqKey.rootSeed(KEY_DIR);
require("./identityHash.cjs").configureIdentityHash(ROOT_SEED);
const POLL_KEY = pqKey.loadOrGenerate(KEY_DIR, console.log, "poll_mldsa65.pem");

// -- Local one-time-use tracking (defense-in-depth only) --------------------
// The AUTHORITATIVE enforcement against session replay belongs on-chain
// (reject a registration tx whose didit_session_id has been seen before,
// same pattern as the existing identity_hash uniqueness check). This local
// table only prevents this one enclave instance from signing the same
// (session, poll) pair twice for two different keys -- it does not
// substitute for the on-chain check, since an operator with instance access
// could in principle reset it. That's an accepted, documented limitation of
// this first build, not a claimed guarantee.
//
// Primary key is (session_id, poll_id), NOT session_id alone -- one Didit
// verification session legitimately backs attestations for many different
// polls over time (each poll has its own per-poll voter_pub_key, per the
// voting-write spec), so session_id alone would let the very first real
// attestation ever issued permanently lock out every later poll for that
// person. Found live 2026-10-03: a single real session got "session_id
// already consumed for a different key/poll" (409) on every bill after the
// first successful /attest call for it, including from a diagnostic test
// call made with throwaway values -- that diagnostic call is exactly the
// kind of request this schema should never have let collide with a real
// poll's attestation in the first place.
const db = new Database(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS consumed_sessions (
    session_id TEXT NOT NULL,
    voter_pub_key TEXT NOT NULL,
    poll_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL,
    PRIMARY KEY (session_id, poll_id)
  )
`);

// Two-party-threshold recovery key store. Holds a random wrapping key `k`
// per enrolled person, keyed by the Firebase UID carried in Didit's own
// vendor_data (the same JSON blob -- {"userId": "..."} -- populist.js
// already parses from webhook payloads; checkDiditSession's raw decision
// response carries the identical field, just unread until now). `k` is
// released only after a FRESH liveness+face-match success against the
// person's ORIGINAL enrollment portrait (Didit's BIOMETRIC_AUTHENTICATION
// workflow -- no document re-submission, ever, after first enrollment).
//
// Why this closes the single-party-correlation gap document_key opened:
// `k` alone is useless -- it only wraps an `enc_secret` ciphertext this
// enclave never sees, held in the relay's off-chain receipt store (a
// DIFFERENT party). Conversely the receipt store's enc_secret is useless
// without `k`. Neither party alone can recover person_secret or correlate
// a person across polls -- restoring the patent's original two-party
// threshold (composition.tex's enrollment/recovery-phase prose), using a
// capability Didit actually, confirmedly exposes (a match decision) rather
// than the idealized "deterministically re-derive a key from the biometric
// template" the spec assumed before anyone checked.
//
// Separate table, separate replay-guard scope from consumed_sessions above
// on purpose: enrolling for recovery and attesting a vote are independent
// actions that must never block each other's use of the same underlying
// Didit session.
db.exec(`
  CREATE TABLE IF NOT EXISTS recovery_keys (
    firebase_uid TEXT PRIMARY KEY,
    k_hex TEXT NOT NULL,
    created_at TEXT NOT NULL
  )
`);
db.exec(`
  CREATE TABLE IF NOT EXISTS consumed_recovery_enroll_sessions (
    session_id TEXT PRIMARY KEY,
    firebase_uid TEXT NOT NULL,
    consumed_at TEXT NOT NULL
  )
`);

// One-time migration from the old session_id-only-PK schema: if a
// pre-existing consumed_sessions table still has the old single-column
// primary key, rebuild it under the new composite key, preserving every
// row (no data is lost -- each old row already had a unique session_id,
// which remains unique paired with its own poll_id under the new schema).
const existingSchema = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='consumed_sessions'").get();
if (existingSchema && existingSchema.sql && !existingSchema.sql.includes("PRIMARY KEY (session_id, poll_id)")) {
  console.log("Migrating consumed_sessions to composite (session_id, poll_id) primary key...");
  db.exec(`
    ALTER TABLE consumed_sessions RENAME TO consumed_sessions_old_session_id_pk;
    CREATE TABLE consumed_sessions (
      session_id TEXT NOT NULL,
      voter_pub_key TEXT NOT NULL,
      poll_id TEXT NOT NULL,
      consumed_at TEXT NOT NULL,
      PRIMARY KEY (session_id, poll_id)
    );
    INSERT INTO consumed_sessions SELECT * FROM consumed_sessions_old_session_id_pk;
    DROP TABLE consumed_sessions_old_session_id_pk;
  `);
  console.log("Migration complete.");
}

// -- Didit API keys: fetched once from the secret store at start, kept only
// in memory, never logged, never returned by any endpoint. ------------------
let diditApiKey = null;
// Per-consumer Didit applications (diditKeys.cjs): DIDIT_TENANT_SECRETS names
// one secret per tenant; each key is fetched once at start, like the default.
let diditKeys = null;

async function fetchDiditApiKey(ref = DIDIT_SECRET) {
  return cloud.secrets.get(ref);
}

// -- Object store buckets: the audit log, and App Attest device keys. -------
const auditBucket = cloud.objects(AUDIT_LOG_BUCKET);

// Every audit record goes through this chain (auditChain.cjs): the bucket's
// records must reproduce the signed head the TSA witness timestamps.
const auditChain = require("./auditChain.cjs").createAuditChain(db, {
  privateKey: PRIVATE_KEY_OBJ,
  async put({ objectName, body, contentType, opcMeta }) {
    await auditBucket.put(objectName, body, { contentType, metadata: opcMeta });
  }
});


// -- Didit verification: this service calls Didit directly, independent of
// anything Populist's backend reports. ---------------------------------------
//
// Auth header: Didit's real API requires `x-api-key: <key>`, not
// `Authorization: Bearer <key>` -- confirmed live against a real session's
// /decision/ endpoint: Bearer gets 403 "Authentication credentials were not
// provided or are invalid." with the exact same (valid, current) key that
// succeeds instantly with x-api-key. This was the actual cause of every
// /attest call 500ing with the generic {"error":"internal error"} body --
// not a stale/rotated key (the deployed key matched the Didit dashboard's
// current key byte-for-byte), just the wrong header name on this one call.
// populist.js's own session-creation call (POST /v2/session/) already uses
// x-api-key correctly, which is why verification itself worked while this
// independent re-check never could.
// userId (optional): the caller's "<tenant>:<uid>" picks that consumer's key.
async function checkDiditSession(sessionId, userId) {
  const res = await fetch(`https://verification.didit.me/v3/session/${encodeURIComponent(sessionId)}/decision/`, {
    headers: { "x-api-key": userId === undefined ? diditApiKey : diditKeys.keyFor(userId) }
  });
  if (!res.ok) {
    throw new Error(`Didit API returned ${res.status}`);
  }
  // v3 lists features as arrays (id_verifications, poa_verifications, ...);
  // the normalizer adds the singular names this service reads.
  return require("./diditDecision.cjs").normalizeDiditDecision(await res.json());
}

// Used by /attest's replay-guard grace window: a (session_id, poll_id) slot
// that's already been consumed by a different key may still be reassigned
// to a new key as long as the poll itself is still open -- this ties the
// window to something an operator already controls (closing the poll),
// rather than an arbitrary timer baked into this service. Fails closed: any
// error, an explicit "closed" status, or RELAY_BASE_URL being unset all
// return false (no reassignment), matching today's permanent-lock behavior
// rather than silently opening the window on a relay hiccup. A 404 is the
// one exception -- see below.
async function isPollOpen(pollId) {
  if (!RELAY_BASE_URL) return false;
  try {
    const res = await fetch(`${RELAY_BASE_URL.replace(/\/$/, "")}/polls/${encodeURIComponent(pollId)}`);
    if (res.status === 404) {
      // Polls are created lazily, on a poll's first successfully-committed
      // cast (ShywareLLC/core's ensure-poll pattern) -- a poll that has
      // never had one yet will ALWAYS 404 here, which is the normal state
      // for a brand-new poll's very first vote attempt, not evidence the
      // poll is closed. Treating a 404 as "closed" made the grace window
      // permanently unreachable for exactly the single most common case it
      // exists to fix: a transient failure on a poll's first-ever attempt,
      // before any ballot for it has ever landed on-chain. Found live
      // 2026-10-04 -- a real device repeatedly hit "session_id already
      // consumed a different key for this poll" on a poll that had simply
      // never been created yet.
      return true;
    }
    if (!res.ok) return false;
    const poll = await res.json();
    return poll.status === "open" || poll.status === "pending";
  } catch {
    return false;
  }
}

const PUBLICATION_ADMISSION_SECRET = process.env.PUBLICATION_ADMISSION_SECRET;

const app = express();
// The co-located device authority, byte for byte, ahead of the JSON parser.
{ const p = require("./deviceAuthorityProxy.cjs").deviceAuthorityProxy(process.env.DEVICE_AUTHORITY_URL); if (p) app.use(p); }
app.use(express.json({ limit: "2mb" }));
app.use(require("./browserCors.cjs").browserCors);

// GET /audit-log/head -- the latest audit-chain head, signed with the
// enclave's key (message: "shyware-audit-head-v1\n<seq>\n<head>\n<at>").
app.get("/audit-log/head", (_req, res) => {
  res.set("Cache-Control", "no-store");
  res.json(auditChain.head());
});

app.get("/health", (_req, res) => {
  res.json({ status: "healthy", hasKey: Boolean(diditApiKey) });
});

// Returns the enclave's own public key -- this is what an operator pins as
// --didit-pubkey. Not secret; this is meant to be published/verifiable.
app.get("/pubkey", (_req, res) => {
  res.json({ algorithm: "ML-DSA-65", publicKeyHex: PUBLIC_KEY_HEX });
});

// Returns the poll operator key's public key -- what an operator configures
// as --operator-pubkey on shyvoting-abci. Not secret, as /pubkey above.
app.get("/poll-pubkey", (_req, res) => {
  res.json({ algorithm: "ML-DSA-65", publicKeyHex: POLL_KEY.publicKeyHex });
});

// The verifier supplies a fresh challenge. REPORT_DATA binds that challenge,
// the service signing key and source digest; it is not a measured-boot proof
// that Node executed only this file.
app.get("/attestation", (req, res) => {
  res.set("Cache-Control", "no-store");
  const challenge = req.query.challenge;
  if (typeof challenge !== "string" || !/^[0-9a-f]{64}$/.test(challenge)) {
    return res.status(400).json({ error: "Supply a fresh 32-byte lowercase hex challenge" });
  }
  const codeHash = crypto.createHash("sha256").update(fs.readFileSync(__filename)).digest("hex");
  const keyBinding = crypto.createHash("sha256")
    .update("shyware-enrollment-attestation-v1\0")
    .update(Buffer.from(PUBLIC_KEY_HEX, "hex"))
    .update(Buffer.from(challenge, "hex")).digest("hex");
  const expectedReportData = codeHash + keyBinding;
  const result = spawnSync(path.join(__dirname, "fetch-attestation-linux"), [], {
    input: expectedReportData + "\n", encoding: "utf8", timeout: 30000, maxBuffer: 1024 * 1024
  });
  if (result.error || result.status !== 0) {
    return res.status(503).json({ error: "Hardware report capture unavailable" });
  }
  let report;
  try { report = JSON.parse(result.stdout); }
  catch { return res.status(503).json({ error: "Invalid hardware report output" }); }
  const evidence = {
    contract: "shyware-enrollment-attestation-v1", challenge,
    public_key_hex: PUBLIC_KEY_HEX, code_sha256: codeHash,
    report_b64: report.report_b64, cert_chain_b64: report.cert_chain_b64,
    report_data_hex: report.report_data_hex, verification: report.verification,
    workload_measurement_verified: false
  };
  res.json({ ...evidence, signature_hex: crypto.sign(null, Buffer.from(JSON.stringify(evidence)), PRIVATE_KEY_OBJ).toString("hex") });
});

// Extracts {userId} from Didit's vendor_data field on a decision payload --
// the same JSON shape populist.js already parses from webhook payloads
// (updateUserVerificationStatusFromDidit), just read here instead of there.
// Throws if vendor_data is missing/malformed/has no userId: both new
// endpoints below need a real Firebase UID to key the recovery store by,
// and a session with no vendor_data can't have one.
function extractFirebaseUidFromVendorData(decision) {
  if (!decision.vendor_data) {
    throw new Error("Didit session has no vendor_data -- cannot determine which account this belongs to");
  }
  let parsed;
  try {
    parsed = JSON.parse(decision.vendor_data);
  } catch {
    throw new Error("Didit session's vendor_data is not valid JSON");
  }
  if (!parsed.userId) {
    throw new Error("Didit session's vendor_data has no userId field");
  }
  return String(parsed.userId);
}

// POST /recovery/enroll -- one-time (per person, idempotent on retry): given
// a completed, Approved Didit session (the original KYC session, or any
// other Approved session for this account), mints and returns a random
// wrapping key `k`. Idempotent: if this person already has a stored `k`
// (a prior successful enrollment), returns the SAME one rather than
// minting a new one and silently orphaning whatever enc_secret the caller
// already wrapped under the old key in the receipt store.
//
// This key is deliberately handed to the caller in the clear, once, right
// now -- the caller uses it immediately to wrap person_secret into
// enc_secret and send that to the relay's receipt store, then is expected
// to discard `k` locally. This enclave keeps its OWN copy (that's the
// entire point: releasing it again later, gated on a fresh biometric
// match, is what makes recovery keyless) -- see the recovery_keys table's
// doc comment above for the two-party-threshold reasoning.
app.post("/recovery/enroll", async (req, res) => {
  const { session_id } = req.body || {};
  if (!session_id) {
    return res.status(400).json({ error: "session_id is required" });
  }
  try {
    const already = db.prepare("SELECT session_id FROM consumed_recovery_enroll_sessions WHERE session_id = ?").get(session_id);
    if (already) {
      return res.status(409).json({ error: "session_id already used for recovery enrollment" });
    }

    const decision = await checkDiditSession(session_id);
    if (decision.status !== "Approved") {
      return res.status(403).json({ error: `Didit session status is '${decision.status}', not Approved` });
    }
    // Only the device that started this verification: session ids aren't
    // secret (Populist's DB, logs, the ledger), so claiming `k` takes the
    // enrollment secret whose hash Didit carries in vendor_data.
    if (!require("./voteShareGrants.cjs").matchesCommitment(decision, req.body?.enrollment_secret)) {
      return res.status(403).json({ error: "This verification wasn't started on this device", code: "commitment_mismatch" });
    }
    const firebaseUid = extractFirebaseUidFromVendorData(decision);

    const existing = db.prepare("SELECT k_hex FROM recovery_keys WHERE firebase_uid = ?").get(firebaseUid);
    const kHex = existing ? existing.k_hex : crypto.randomBytes(32).toString("hex");
    if (!existing) {
      db.prepare("INSERT INTO recovery_keys (firebase_uid, k_hex, created_at) VALUES (?, ?, ?)")
        .run(firebaseUid, kHex, new Date().toISOString());
    }
    db.prepare("INSERT INTO consumed_recovery_enroll_sessions (session_id, firebase_uid, consumed_at) VALUES (?, ?, ?)")
      .run(session_id, firebaseUid, new Date().toISOString());

    res.json({ k_hex: kHex, reused_existing_key: Boolean(existing) });
  } catch (err) {
    console.error("recovery/enroll error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

// POST /recovery/release -- re-derives (releases) the SAME wrapping key `k`
// an earlier /recovery/enroll call minted, gated on a FRESH liveness +
// face-match success against this person's ORIGINAL enrollment portrait.
// The caller supplies a Didit session_id from a workflow_type=
// BIOMETRIC_AUTHENTICATION session -- face scan only, no document
// resubmission, compared automatically against the portrait captured
// during the original KYC enrollment (Didit resolves the reference image
// itself; this enclave doesn't manage portraits at all).
//
// Checks sub-signals defensively, not just the top-level decision status:
// Didit's own docs describe biometric-auth success as requiring BOTH
// liveness_checks[] and face_matches[] entries to show "Approved" --
// top-level status may or may not already aggregate that, so this checks
// both explicitly rather than assuming.
app.post("/recovery/release", async (req, res) => {
  const { session_id } = req.body || {};
  if (!session_id) {
    return res.status(400).json({ error: "session_id is required" });
  }
  try {
    const decision = await checkDiditSession(session_id);
    if (decision.status !== "Approved") {
      return res.status(403).json({ error: `Didit session status is '${decision.status}', not Approved` });
    }
    const livenessChecks = decision.liveness_checks || [];
    const faceMatches = decision.face_matches || [];
    const livenessOk = livenessChecks.length === 0 || livenessChecks.every((c) => c.status === "Approved");
    const faceMatchOk = faceMatches.length === 0 || faceMatches.every((c) => c.status === "Approved");
    if (!livenessOk || !faceMatchOk) {
      return res.status(403).json({ error: "liveness or face-match check did not pass", livenessChecks, faceMatches });
    }

    const firebaseUid = extractFirebaseUidFromVendorData(decision);
    const row = db.prepare("SELECT k_hex FROM recovery_keys WHERE firebase_uid = ?").get(firebaseUid);
    if (!row) {
      return res.status(404).json({ error: "no recovery key enrolled for this account -- call /recovery/enroll first" });
    }
    res.json({ k_hex: row.k_hex });
  } catch (err) {
    console.error("recovery/release error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

// -- Poll-creation signing --------------------------------------------------
//
// Unlike /attest, there is no independent third party (Didit) to check a
// poll-create request against -- "should this poll exist" is purely a
// Populist-operational decision, not something this service can verify on
// its own. So this endpoint is authenticated the same way /audit-log is: a
// shared secret known only to populist.js and this instance, not open to
// any caller. What moving this signing INTO the enclave still buys: the
// private key never sits in populist.js's own process memory or .env file,
// so a compromise of the Populist backend alone cannot forge a poll-create
// signature -- the attacker would also need this instance's shared secret
// AND to reach this enclave, not just read one file on one box.
//
// Message format must exactly match the Go core's pollCreateMessage
// (ShywareLLC/core domain/state/polls.go): pollId:question:options
// (comma-joined):method:startTime:endTime -- signed with the poll key (ML-DSA-65),
// matching domain/state's verifyOperatorSignature.
app.post("/sign-poll-create", async (req, res) => {
  const timestamp = new Date().toISOString();
  const caller = {
    ip: req.get("cf-connecting-ip") || req.ip,
    directPeerIp: req.ip,
    cfRay: req.get("cf-ray") || null
  };

  const authHeader = req.get("authorization") || "";
  const presented = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!timingSafeEqual(presented, POLL_SIGNING_SHARED_SECRET)) {
    await logPollCreateRequest({ timestamp, caller, outcome: "unauthorized", httpStatus: 401 });
    return res.status(401).json({ error: "unauthorized" });
  }

  const { poll_id, question, options, voting_method, start_time, end_time } = req.body || {};
  if (!poll_id || !question || !Array.isArray(options) || options.length < 2 ||
      !voting_method || !start_time || end_time === undefined || end_time === null || end_time === "") {
    await logPollCreateRequest({ timestamp, caller, poll_id: poll_id || null, outcome: "bad_request", httpStatus: 400 });
    return res.status(400).json({
      error: "poll_id, question, options (array, >=2), voting_method, start_time, end_time (0: open-ended) are required"
    });
  }

  try {
    // core pollrules.OperatorMessage (display name, ":sealed", ":zk").
    const message = require("./pollCreateMessage.cjs").pollCreateMessage(req.body);
    // ML-DSA-65 over the message itself (core pollrules.VerifyOperatorSignature).
    const signature = crypto.sign(null, Buffer.from(message, "utf8"), POLL_KEY.privateKey);
    await logPollCreateRequest({ timestamp, caller, poll_id, question, outcome: "signed", httpStatus: 200 });
    res.json({ signature: signature.toString("base64") });
  } catch (err) {
    console.error("sign-poll-create error:", err.message);
    await logPollCreateRequest({
      timestamp, caller, poll_id: poll_id || null,
      outcome: "internal_error", errorMessage: err.message, httpStatus: 500
    });
    res.status(500).json({ error: "internal error" });
  }
});

// Poll lifecycle signatures (core pollrules), with the same poll key and the
// same shared-secret gate as /sign-poll-create:
//   /sign-poll-close  {poll_id, round}            "shyware-poll-close:v2:<poll>:<round>"
//   /sign-poll-reopen {poll_id, end_time, round}  "shyware-poll-reopen:v2:<poll>:<end_time>:<round>"
//   /sign-poll-delete {poll_id}                   "shyware-poll-delete:v1:<poll>"
// round is the poll's lifecycle_round as the chain reports it: from the
// chain's lifecycle-round height a pause or resume is accepted only at its
// round, so no one can replay one they have seen (core c18dee9). Without a
// round the v1 messages are signed, which only a chain before that height
// accepts.
// Closing only pauses a poll; reopen resumes it; delete erases the poll with
// all its records (this enclave erases its own when the chain shows the
// tombstone; see pollRetention.cjs).
function pollLifecycleRoute(action, message) {
  return async (req, res) => {
    const timestamp = new Date().toISOString();
    const caller = {
      ip: req.get("cf-connecting-ip") || req.ip,
      directPeerIp: req.ip,
      cfRay: req.get("cf-ray") || null
    };
    const authHeader = req.get("authorization") || "";
    const presented = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    if (!timingSafeEqual(presented, POLL_SIGNING_SHARED_SECRET)) {
      await logPollCreateRequest({ timestamp, caller, action, outcome: "unauthorized", httpStatus: 401 });
      return res.status(401).json({ error: "unauthorized" });
    }
    const body = req.body || {};
    const msg = typeof body.poll_id === "string" && body.poll_id ? message(body) : null;
    if (!msg) return res.status(400).json({ error: "poll_id is required (and end_time, 0 or later, to reopen; round, if given, a whole number)" });
    try {
      const signature = crypto.sign(null, Buffer.from(msg, "utf8"), POLL_KEY.privateKey);
      await logPollCreateRequest({ timestamp, caller, poll_id: body.poll_id, action, outcome: "signed", httpStatus: 200 });
      res.json({ signature: signature.toString("base64") });
    } catch (err) {
      console.error(`sign-poll-${action} error:`, err.message);
      res.status(500).json({ error: "internal error" });
    }
  };
}
const lifecycleRound = (b) => (b.round === undefined ? null : Number.isSafeInteger(b.round) && b.round >= 0 ? b.round : NaN);
app.post("/sign-poll-close", pollLifecycleRoute("close", (b) => {
  const r = lifecycleRound(b);
  return Number.isNaN(r) ? null : r === null ? `shyware-poll-close:v1:${b.poll_id}` : `shyware-poll-close:v2:${b.poll_id}:${r}`;
}));
app.post("/sign-poll-reopen", pollLifecycleRoute("reopen", (b) => {
  const r = lifecycleRound(b);
  if (!Number.isSafeInteger(b.end_time) || b.end_time < 0 || Number.isNaN(r)) return null;
  return r === null ? `shyware-poll-reopen:v1:${b.poll_id}:${b.end_time}` : `shyware-poll-reopen:v2:${b.poll_id}:${b.end_time}:${r}`;
}));
app.post("/sign-poll-delete", pollLifecycleRoute("delete", (b) => `shyware-poll-delete:v1:${b.poll_id}`));

// POST /sign-relaunch {old_chain_id, final_height, final_block_hash, final_app_hash, new_chain_id}:
// the operator's relaunch notice for Thumbprint's chain (relaunchNotice.cjs), with the same poll key
// and the same shared-secret gate as the lifecycle acts, logged the same way. The witness checks the
// head against the one it recorded; deploy/validator/relaunch-chain.sh takes the notice.
app.post("/sign-relaunch", async (req, res) => {
  const timestamp = new Date().toISOString();
  const caller = { ip: req.get("cf-connecting-ip") || req.ip, directPeerIp: req.ip, cfRay: req.get("cf-ray") || null };
  const authHeader = req.get("authorization") || "";
  if (!timingSafeEqual(authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "", POLL_SIGNING_SHARED_SECRET)) {
    await logPollCreateRequest({ timestamp, caller, action: "relaunch", outcome: "unauthorized", httpStatus: 401 });
    return res.status(401).json({ error: "unauthorized" });
  }
  const notice = require("./relaunchNotice.cjs").signRelaunchNotice(req.body, POLL_KEY.privateKey);
  if (!notice) return res.status(400).json({ error: "old_chain_id, final_height, final_block_hash, final_app_hash and a different new_chain_id are required" });
  await logPollCreateRequest({ timestamp, caller, action: "relaunch", old_chain_id: notice.old_chain_id, final_height: notice.final_height,
    new_chain_id: notice.new_chain_id, outcome: "signed", httpStatus: 200 });
  res.json(notice);
});

// Same self-telemetry principle as logAttestRequest below -- this
// service's own record of what it signed is the trusted vantage point, not
// an external witness. Separate poll-create-requests/ prefix so this never
// commingles with /attest's or /audit-log's records.
async function logPollCreateRequest(record) {
  try {
    const requestId = crypto.randomUUID();
    await auditChain.append(`poll-create-requests/${record.timestamp}-${requestId}.json`, JSON.stringify({ requestId, ...record }));
  } catch (err) {
    console.error("logPollCreateRequest error:", err.message);
  }
}

// -- Apple App Attest device-key store ---------------------------------------
//
// Three plain operations backed by OCI Object Storage: store a device's
// already-verified public key, look it up again for a later assertion
// check, and delete it on de-registration. No App Attest-specific logic
// lives here on purpose -- that verification (CBOR parsing, cert-chain
// verification against Apple's root CA) already exists and is tested in Go
// (ShywareLLC/core services/attest.AppAttestVerifier); duplicating it here
// in a second language would just be a second place for it to drift or be
// wrong. This store's only contract: whatever the caller says to store is
// already-verified, so store it durably; whatever's stored, hand it back
// unchanged.
function deviceKeyAuthorized(req) {
  const authHeader = req.get("authorization") || "";
  const presented = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  return timingSafeEqual(presented, DEVICE_KEY_SHARED_SECRET);
}

function deviceKeyObjectName(keyId) {
  return `device-keys/${encodeURIComponent(keyId)}.json`;
}

const deviceKeyBucket = cloud.objects(DEVICE_KEY_BUCKET);

app.post("/register-device", async (req, res) => {
  if (!deviceKeyAuthorized(req)) {
    return res.status(401).json({ error: "unauthorized" });
  }

  const { keyId, pubKeyDER } = req.body || {};
  if (!keyId || !pubKeyDER) {
    return res.status(400).json({ error: "keyId and pubKeyDER (base64 DER) are required" });
  }
  // Fail fast on garbage input rather than silently storing an unusable value.
  try {
    Buffer.from(pubKeyDER, "base64");
  } catch {
    return res.status(400).json({ error: "pubKeyDER must be base64-encoded" });
  }

  try {
    await deviceKeyBucket.put(deviceKeyObjectName(keyId),
      Buffer.from(JSON.stringify({ keyId, pubKeyDER, registeredAt: new Date().toISOString() })),
      { contentType: "application/json" });
    res.json({ success: true });
  } catch (err) {
    console.error("register-device error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

app.get("/device-key/:keyId", async (req, res) => {
  if (!deviceKeyAuthorized(req)) {
    return res.status(401).json({ error: "unauthorized" });
  }

  try {
    const body = await deviceKeyBucket.get(deviceKeyObjectName(req.params.keyId));
    if (!body) {
      return res.status(404).json({ error: `key ${req.params.keyId} not registered` });
    }
    res.json(JSON.parse(body.toString("utf8")));
  } catch (err) {
    console.error("device-key lookup error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

app.delete("/device-key/:keyId", async (req, res) => {
  if (!deviceKeyAuthorized(req)) {
    return res.status(401).json({ error: "unauthorized" });
  }

  try {
    // Deleting an already-gone key succeeds (the adapter treats a missing
    // object as done, as de-registering it is).
    await deviceKeyBucket.del(deviceKeyObjectName(req.params.keyId));
    res.json({ success: true });
  } catch (err) {
    console.error("device-key delete error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

// -- Self-telemetry: the enclave records its own request history ------------
//
// Cloudflare (or any other external proxy fronting this instance) is
// deliberately NOT the source of truth for "did this attestation request
// happen" -- an external witness's own logging code is unattested and
// operator-authored, so it can't be trusted any more than populist.js
// itself can. The enclave's own code, running under SEV-SNP memory
// encryption and independently verifying against Didit before it will
// ever sign anything, is the actually-trusted vantage point. So the
// enclave logs every /attest call it processes -- success, rejection, or
// error -- from its own referrer/caller-observed side, to the same OCI
// Object Storage bucket as /audit-log (instance-principal identity, no
// static credential), under a separate attest-requests/ prefix so this
// self-telemetry is never commingled with the Didit webhook records
// populist.js forwards via /audit-log.
async function logAttestRequest(record) {
  try {
    const requestId = crypto.randomUUID();
    await auditChain.append(`attest-requests/${record.timestamp}-${requestId}.json`, JSON.stringify({ requestId, ...record }));
  } catch (err) {
    // Non-fatal: never let telemetry-write failure affect the actual
    // attestation response the caller is waiting on.
    console.error("logAttestRequest error:", err.message);
  }
}

function documentIdentityHash(decision, pollId) {
  const idv = decision.id_verification || {};
  if (!idv.document_number) throw new Error("Verified document identity is unavailable");
  const documentKey = `${idv.document_type || ""}:${idv.issuing_state || idv.country || ""}:${idv.document_number}`;
  return require("./identityHash.cjs").identityHashOf(documentKey, pollId);
}

app.post("/voter-reveal/identity", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const auth = req.get("authorization") || "";
  if (!timingSafeEqual(auth.startsWith("Bearer ") ? auth.slice(7) : "", POLL_SIGNING_SHARED_SECRET)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  const { session_id, poll_id, user_id } = req.body || {};
  if (typeof session_id !== "string" || !session_id || typeof poll_id !== "string" || !poll_id || typeof user_id !== "string" || !user_id) {
    return res.status(400).json({ error: "session_id, poll_id and user_id are required" });
  }
  try {
    const decision = await checkDiditSession(session_id);
    if (decision.status !== "Approved" || extractFirebaseUidFromVendorData(decision) !== user_id) {
      return res.status(403).json({ error: "Identity verification failed" });
    }
    // Read-only: no enrollment signature, session consumption or device-key change.
    return res.json({ identity_hash: documentIdentityHash(decision, poll_id) });
  } catch {
    return res.status(503).json({ error: "Identity verification unavailable" });
  }
});

// POST /device-secret/enroll -- right after Didit verification, the device
// presents its session ONCE and gets a secret; the session is consumed.
// POST /vote-share/attest-key -- the device proves it holds that secret and
// the enclave reinstates for its signing key; the device then signs each
// vote-share grant itself. A Didit session id alone can do neither.
// See voteShareGrants.cjs.
// Sign-in accounts (oidcEnrollment.cjs): each issuer's keys, cached; a
// tenant's manifest is read from the community ledgers it may live on.
const oidcEnrollment = require("./oidcEnrollment.cjs");
const issuerKeys = oidcEnrollment.createIssuerKeys();
async function anyTenantManifest(tenant) {
  for (const ledger of Object.keys(TWO_LIST_LEDGERS)) {
    const m = await tenantManifest(ledger, tenant);
    if (m) return m;
  }
  return null;
}

require("./voteShareGrants.cjs").installVoteShareRoutes(app, {
  db,
  privateKey: PRIVATE_KEY_OBJ,
  checkAccount: oidcEnrollment.createAccountCheck({ manifestOf: anyTenantManifest, keysFor: (issuer) => issuerKeys(issuer) }),
  documentKeyOf(decision) {
    const idv = decision.id_verification || {};
    if (!idv.document_number) return null;
    return `${idv.document_type || ""}:${idv.issuing_state || idv.country || ""}:${idv.document_number}`;
  },
  logAttest: (record) => logAttestRequest(record),
  // "tenant/core/id" scopes: only on a configured ledger, and only the scopes
  // the tenant's on-chain provider allows (scopePolicy.cjs): store entries
  // for Didit tenants (one provider per tenant, so no one holds two entries
  // in a scope), and "<tenant>/recovery/holder" for Didit and Identus tenants.
  async checkScope(scope, body) {
    if (!scope.includes("/")) return null;
    const [tenant, core, id] = scope.split("/");
    if (!TENANT_ID.test(tenant || "") || !ATTESTED_CORES.includes(core) || !id || scope.split("/").length !== 3) return "Invalid ledger scope";
    return scopeAllowed(await tenantProvider(body?.ledger, tenant), core, id) ? null : "This tenant's identity provider does not use this scope";
  },
  checkDiditSession,
  firebaseUidOf: extractFirebaseUidFromVendorData,
  async log(record) {
    try {
      await auditChain.append(`vote-share-keys/${record.timestamp}-${crypto.randomUUID()}.json`, JSON.stringify(record));
    } catch (err) {
      console.error("vote-share grant log error:", err.message);
    }
  }
});

// POST /participation-stamp -- "I voted" stamps; see participationStamp.cjs.
require("./participationStamp.cjs").installParticipationStamp(app, {
  db,
  privateKey: PRIVATE_KEY_OBJ,
  async readInspection(pollId) {
    if (!RELAY_BASE_URL) throw new Error("RELAY_BASE_URL not set");
    const response = await fetch(`${RELAY_BASE_URL.replace(/\/$/, "")}/polls/${encodeURIComponent(pollId)}/inspection`, { signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new Error(`inspection HTTP ${response.status}`);
    return response.json();
  },
  async log(record) {
    try {
      await auditChain.append(`participation-stamps/${record.timestamp}-${crypto.randomUUID()}.json`, JSON.stringify(record));
    } catch (err) {
      console.error("participation stamp log error:", err.message);
    }
  }
});

// POST /verification/attest -- independently verifies a Didit approval and
// binds it to the Firebase account carried in Didit's vendor_data.
app.post("/verification/attest", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { session_id, user_id } = req.body || {};
  if (typeof session_id !== "string" || !session_id ||
      typeof user_id !== "string" || !user_id) {
    return res.status(400).json({ error: "session_id and user_id are required" });
  }

  try {
    const decision = await checkDiditSession(session_id);
    const decisionUserId = extractFirebaseUidFromVendorData(decision);
    if (decision.status !== "Approved" || decisionUserId !== user_id) {
      await logAttestRequest({
        timestamp: new Date().toISOString(),
        session_id,
        user_id,
        outcome: "verification_not_approved",
        diditStatus: decision.status,
        httpStatus: 403
      });
      return res.status(403).json({ error: "Identity verification failed" });
    }

    const decisionHash = crypto.createHash("sha256")
      .update(JSON.stringify(decision), "utf8")
      .digest("hex");
    const evidence = {
      contract: "shyware-didit-verification-attestation-v1",
      session_id,
      user_id,
      status: "Approved",
      decision_hash: decisionHash
    };
    const message = Buffer.from([
      evidence.contract,
      evidence.session_id,
      evidence.user_id,
      evidence.status,
      evidence.decision_hash
    ].join("\0"), "utf8");
    const signature = crypto.sign(null, message, PRIVATE_KEY_OBJ);
    await logAttestRequest({
      timestamp: new Date().toISOString(),
      session_id,
      user_id,
      outcome: "verification_signed",
      decisionHash,
      httpStatus: 200
    });
    return res.json({
      ...evidence,
      signature_hex: signature.toString("hex")
    });
  } catch (err) {
    console.error("verification/attest error:", err.message);
    return res.status(503).json({ error: "Identity verification unavailable" });
  }
});

// Paired envelopes are checked here privately; only independently sorted lists
// and the admission authority signature are returned for ledger publication.
// Thumbprint's RA key (ML-DSA-65, hex), which co-signs recovery updates.
const reconciliationPublicKey = process.env.RECONCILIATION_PUBLIC_KEY_HEX ? pqKey.publicKeyFromHex(process.env.RECONCILIATION_PUBLIC_KEY_HEX.trim().toLowerCase(), "RECONCILIATION_PUBLIC_KEY_HEX") : null;
require('./voteRecovery.cjs').installVoteRecovery({app, db,
 authorize: req => Boolean(PUBLICATION_ADMISSION_SECRET) && timingSafeEqual((req.get('authorization') || '').replace(/^Bearer /,''), PUBLICATION_ADMISSION_SECRET),
 checkDiditSession, documentIdentityHash, extractFirebaseUidFromVendorData,
 relayBaseURL: RELAY_BASE_URL,
 getApiKey: () => diditApiKey, privateKey: PRIVATE_KEY_OBJ, workflowID: process.env.RECOVERY_BIOMETRIC_WORKFLOW_ID,
 reinstateRegistry: reinstateThumbprintRegistry,
});

// After Thumbprint's portrait-matched scan (voteRecovery.cjs): the gate's
// signature over the person's chosen suspended devices on Thumbprint's
// registry (tx 19), for the relay's RA to co-sign. documentHash(scope) is the
// scanned person's identity hash for a scope.
async function reinstateThumbprintRegistry({ documentHash, pick }) {
  const M = require("./membershipPublication.cjs");
  const snapshot = await registrySnapshot(THUMBPRINT_REGISTRY, THUMBPRINT_REGISTRY);
  const reinstatement = M.buildMembershipReinstatement({ snapshot, memberOf: (c) => documentHash(MEMBERSHIP_SCOPE + c), pick });
  deviceBindings.markReinstated(THUMBPRINT_REGISTRY, THUMBPRINT_REGISTRY, reinstatement.commitments);
  return M.signMembershipReinstatement(reinstatement, PRIVATE_KEY_OBJ);
}

app.post("/publication/admit", async (req, res) => {
  const auth = req.get("authorization") || "";
  if (!PUBLICATION_ADMISSION_SECRET || !timingSafeEqual(auth.startsWith("Bearer ") ? auth.slice(7) : "", PUBLICATION_ADMISSION_SECRET)) return res.status(401).json({ error: "unauthorized" });
  // Two-list cores (shystore, ...): same gate, generic builder; voting below is unchanged.
  if (req.body?.membership === true) return admitMembership(req, res);
  if (req.body?.core !== undefined) return admitTwoList(req, res);
  const { poll_id, submissions } = req.body || {};
  if (typeof poll_id !== "string" || !poll_id || !Array.isArray(submissions) || !RELAY_BASE_URL) return res.status(400).json({ error: "Invalid admission request" });
  try {
    const base = RELAY_BASE_URL.replace(/\/$/, "");
    const [snapshotResponse, beaconResponse] = await Promise.all([
      fetch(base + "/polls/" + encodeURIComponent(poll_id) + "/inspection", { signal: AbortSignal.timeout(10000) }),
      fetch(base + "/beacons", { signal: AbortSignal.timeout(10000) })
    ]);
    if (!snapshotResponse.ok || !beaconResponse.ok) return res.status(503).json({ error: "Ledger snapshot unavailable" });
    const snapshot = await snapshotResponse.json();
    const records = JSON.parse(snapshot.records);
    if (records.poll?.poll_id !== poll_id) return res.status(403).json({ error: "Poll scope mismatch" });
    // Each enrollment's idv_attestation_sig (this enclave's own signature over
    // voter_pub_key || poll_id || identity_hash) is verified in
    // buildSeparatedRelease; Didit is not re-asked by session id, which no
    // longer travels with ballots.
    const { buildSeparatedRelease, signSeparatedRelease } = require("./separatedPublication.cjs");
    const release = buildSeparatedRelease(snapshot, submissions, PUBLIC_KEY_OBJ, await beaconResponse.json(), Math.floor(Date.now()/1000), reconciliationPublicKey, db.prepare("SELECT identity_hash,voter_pub_key,owner_hash FROM recovered_vote_devices WHERE poll_id=?").all(poll_id), { ...(await eligibilityOptions(poll_id)) });
    return res.json(signSeparatedRelease(release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (Number.isInteger(error.submissionIndex)) {
      const code = require("./separatedPublication.cjs").admissionFailureCode(error);
      console.warn("Publication admission rejected: " + code);
      return res.status(403).json({ error: "Publication admission rejected", reason: code, submission_index: error.submissionIndex });
    }
    return res.status(503).json({ error: "Publication admission unavailable" });
  }
});

// -- The delete-only eligibility authority (eligibility.cjs) -----------------
// Thumbprint's operator delegates one ML-DSA-65 key; the validator registers the
// same key. Requests are self-authenticating (the authority's signature), and
// come straight from the authority's tool: its naming of a participant (a
// document key, or a Didit session) never passes through the relay. Nothing
// here is stored: the ledger's records are the state.
const eligibility = require("./eligibility.cjs");
const ELIGIBILITY_KEY = (() => {
  const hex = String(process.env.ELIGIBILITY_AUTHORITY_PUBKEY_HEX || "").toLowerCase();
  if (!hex) return null;
  if (!pqKey.PUB_HEX.test(hex)) { console.error("ELIGIBILITY_AUTHORITY_PUBKEY_HEX is not an ML-DSA-65 key; ignored"); return null; }
  const key = eligibility.authorityKey(hex);
  if (pqKey.sameKey(key, PUBLIC_KEY_OBJ) || pqKey.sameKey(key, POLL_KEY.publicKey)) {
    console.error("The eligibility authority's key must not be this enclave's; ignored"); return null;
  }
  if (hex === String(process.env.RECONCILIATION_PUBLIC_KEY_HEX || "").toLowerCase()) {
    console.error("The eligibility authority's key must not be the reconciling authority's; ignored"); return null;
  }
  return key;
})();

async function relayAuthorityActions(pollId) {
  const r = await fetch(RELAY_BASE_URL.replace(/\/$/, "") + "/polls/" + encodeURIComponent(pollId) + "/authority-actions", { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error("Authority actions unavailable");
  return r.json();
}

// The gate's eligibility inputs for one of Thumbprint's polls. Without a
// delegated authority there are none to read.
async function eligibilityOptions(pollId) {
  if (!ELIGIBILITY_KEY) return {};
  const authorityActions = await relayAuthorityActions(pollId);
  const ownersOf = (identityHash) => eligibility.ownerHashes(pollId,
    db.prepare("SELECT voter_pub_key FROM authorized_vote_devices WHERE poll_id=? AND identity_hash=?").all(pollId, identityHash).map((r) => r.voter_pub_key),
    db.prepare("SELECT owner_hash FROM recovered_vote_devices WHERE poll_id=? AND identity_hash=?").all(pollId, identityHash).map((r) => r.owner_hash));
  return { authorityActions, ownersOf };
}

async function relayInspection(pollId) {
  const r = await fetch(RELAY_BASE_URL.replace(/\/$/, "") + "/polls/" + encodeURIComponent(pollId) + "/inspection", { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw Object.assign(new Error("No such poll"), { status: r.status === 404 ? 404 : 503 });
  return r.json();
}

// POST /eligibility/action {poll_id, action_type, action_nonce, reason,
// target_commitment, referenced_action_id?, authority_sig, naming?, salt?}:
// returns the co-signed tx 15 for the authority to submit. naming + salt open
// target_commitment (adverse actions); a restore takes its participant from
// the action it references.
app.post("/eligibility/action", async (req, res) => {
  res.set("Cache-Control", "no-store");
  if (!ELIGIBILITY_KEY || !RELAY_BASE_URL) return res.status(501).json({ error: "No eligibility authority is delegated here" });
  const body = req.body || {};
  if (typeof body.poll_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(body.poll_id)) return res.status(400).json({ error: "Invalid poll" });
  let verified;
  try { verified = eligibility.verifyRequest(body, body.poll_id, ELIGIBILITY_KEY); } catch (error) { return res.status(403).json({ error: error.message }); }
  try {
    const [snapshot, actions] = await Promise.all([relayInspection(body.poll_id), relayAuthorityActions(body.poll_id)]);
    if (JSON.parse(snapshot.records).poll?.poll_id !== body.poll_id) return res.status(404).json({ error: "No such poll" });
    let identityHash;
    if (body.action_type === "restore") {
      const referenced = actions.find((a) => a.action_id === body.referenced_action_id);
      const active = referenced && eligibility.activeActions(actions).get(referenced.identity_hash);
      if (!active || active.action_id !== referenced.action_id || referenced.target_commitment !== body.target_commitment) return res.status(409).json({ error: "A restore must reference the participant's active action" });
      identityHash = referenced.identity_hash;
    } else {
      const naming = String(body.naming || "");
      const salt = /^[0-9a-f]{64}$/.test(String(body.salt || "")) ? Buffer.from(body.salt, "hex") : null;
      if (!salt || !naming || naming.length > 256 || eligibility.targetCommitment(naming, salt) !== body.target_commitment) return res.status(403).json({ error: "The naming does not open the target commitment" });
      if (naming.startsWith("document:")) {
        identityHash = require("./identityHash.cjs").identityHashOf(naming.slice("document:".length), body.poll_id);
      } else if (naming.startsWith("didit-session:")) {
        const decision = await checkDiditSession(naming.slice("didit-session:".length));
        if (decision.status !== "Approved") return res.status(422).json({ error: "That verification session is not approved" });
        identityHash = documentIdentityHash(decision, body.poll_id);
      } else {
        return res.status(400).json({ error: "Name the participant by document or by verification session" });
      }
    }
    const transaction = eligibility.buildActionTx(body, identityHash, verified.request, PRIVATE_KEY_OBJ);
    try {
      await auditChain.append(`eligibility-actions/${new Date().toISOString()}-${verified.id}.json`, JSON.stringify({ poll_id: body.poll_id, action_id: verified.id, action_type: body.action_type, timestamp: new Date().toISOString() }));
    } catch (err) { console.error("eligibility audit log error:", err.message); }
    return res.json(transaction);
  } catch (error) {
    return res.status(error.status === 404 ? 404 : 503).json({ error: error.status === 404 ? "No such poll" : "Eligibility authority unavailable" });
  }
});

// POST /eligibility/flush {poll_id, issued_at, authority_sig}: a release that
// only publishes the poll's pending rescissions, now rather than with the next
// submission (and on a paused poll, the only release it takes).
app.post("/eligibility/flush", async (req, res) => {
  res.set("Cache-Control", "no-store");
  if (!ELIGIBILITY_KEY || !RELAY_BASE_URL) return res.status(501).json({ error: "No eligibility authority is delegated here" });
  const { poll_id, issued_at, authority_sig } = req.body || {};
  const now = Math.floor(Date.now() / 1000);
  if (typeof poll_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(poll_id) || !Number.isSafeInteger(issued_at) || Math.abs(now - issued_at) > 300 ||
    !pqKey.verify(ELIGIBILITY_KEY, eligibility.flushMessage(poll_id, issued_at), authority_sig)) {
    return res.status(403).json({ error: "Invalid eligibility authority signature" });
  }
  try {
    const base = RELAY_BASE_URL.replace(/\/$/, "");
    const [snapshot, beacons, options] = await Promise.all([relayInspection(poll_id), (await fetch(base + "/beacons", { signal: AbortSignal.timeout(10000) })).json(), eligibilityOptions(poll_id)]);
    const { buildSeparatedRelease, signSeparatedRelease } = require("./separatedPublication.cjs");
    const release = buildSeparatedRelease(snapshot, [], PUBLIC_KEY_OBJ, beacons, now, reconciliationPublicKey, [], { ...options, removalOnly: true });
    return res.json(signSeparatedRelease(release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (error.message === "Nothing to remove") return res.status(409).json({ error: "Nothing to remove" });
    return res.status(503).json({ error: "Eligibility flush unavailable" });
  }
});

// -- Two-list cores on a shyware ledger -----------------------------------
// TWO_LIST_LEDGERS="community=https://community.shyware.fyi": each ledger's
// public CometBFT RPC. The gate reads the scope's records and recent block
// hashes from the ledger itself, never from the caller.
const TWO_LIST_LEDGERS = Object.fromEntries(String(process.env.TWO_LIST_LEDGERS || "").split(",").map(e => e.trim()).filter(Boolean)
  .map(e => { const at = e.indexOf("="); return [e.slice(0, at), e.slice(at + 1).replace(/\/$/, "")]; }));
const TENANT_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const { scopeAllowed, CORES: ATTESTED_CORES } = require("./scopePolicy.cjs");

// The tenant's identity provider, from its manifest on the ledger itself.
// null for an unknown ledger or tenant; throws when the ledger is unreachable.
async function tenantProvider(ledger, tenant) {
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc || !TENANT_ID.test(String(tenant))) return null;
  try {
    return (await ledgerQuery(rpc, `/-/tenant/${tenant}`)).manifest?.identity?.provider || null;
  } catch (error) {
    if (error.notFound) return null;
    throw error;
  }
}

async function ledgerQuery(rpc, path) {
  const r = await fetch(rpc + "/abci_query?path=" + encodeURIComponent(JSON.stringify(path)), { signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error("Ledger unavailable");
  const response = (await r.json())?.result?.response;
  if (!response || response.code) throw Object.assign(new Error(response?.log || "Ledger query failed"), { notFound: true });
  return JSON.parse(Buffer.from(response.value || "", "base64").toString("utf8"));
}

async function ledgerBeacons(rpc) {
  const status = await (await fetch(rpc + "/status", { signal: AbortSignal.timeout(10000) })).json();
  const top = Number(status?.result?.sync_info?.latest_block_height);
  if (!Number.isInteger(top) || top < 1) throw new Error("Ledger unavailable");
  const chain = await (await fetch(rpc + "/blockchain?minHeight=" + Math.max(1, top - 19) + "&maxHeight=" + top, { signal: AbortSignal.timeout(10000) })).json();
  return Object.fromEntries((chain?.result?.block_metas || []).map(m => [String(m.header.height), String(m.block_id.hash).toLowerCase()]));
}

// Each admitted entry's owner hash, by scope and participant, as voting keeps
// its device records (authorized_vote_devices): the gate's only way to find a
// rescinded participant's entry. Erased with the scope (twoListOwnersRetention).
db.exec("CREATE TABLE IF NOT EXISTS two_list_owners(ledger TEXT NOT NULL,scope TEXT NOT NULL,identity_hash TEXT NOT NULL,owner_hash TEXT NOT NULL,PRIMARY KEY(ledger,scope,identity_hash,owner_hash))");
const ownersOf = (ledger, scope) => (identityHash) => new Set(db.prepare("SELECT owner_hash FROM two_list_owners WHERE ledger=? AND scope=? AND identity_hash=?").all(ledger, scope, identityHash).map((r) => r.owner_hash));
const recordOwner = (ledger, scope) => (identityHash, owner) => db.prepare("INSERT OR IGNORE INTO two_list_owners(ledger,scope,identity_hash,owner_hash) VALUES (?,?,?,?)").run(ledger, scope, identityHash, owner);

// A deleted scope's owner records go with it: the ledger's /deleted/<scope>
// answers once the scope is deleted (nothing is erased at a pause).
async function sweepTwoListOwners() {
  const scopes = db.prepare("SELECT DISTINCT ledger, scope FROM two_list_owners").all();
  let reinstated = 0;
  for (const { ledger, scope } of scopes) {
    const rpc = TWO_LIST_LEDGERS[ledger];
    const [tenant, core, id] = scope.split("/");
    if (!rpc || !id) continue;
    try { await ledgerQuery(rpc, `/${tenant}/${core}/deleted/${id}`); } catch { continue; } // not deleted, or unreachable
    db.prepare("DELETE FROM two_list_owners WHERE ledger=? AND scope=?").run(ledger, scope);
    reinstated++;
  }
  if (reinstated) console.log(`two-list retention: erased owner records for ${reinstated} deleted scope(s)`);
}
if (require.main === module) setInterval(() => sweepTwoListOwners().catch((e) => console.error("two-list retention error:", e.message)), 10 * 60 * 1000).unref();

// The shared eligibility authority's records for a two-list scope, from the ledger.
async function scopeAuthorityActions(rpc, tenant, core, scopingId) {
  try { return await ledgerQuery(rpc, `/${tenant}/${core}/authority-actions/${scopingId}`); } catch (e) { if (e.notFound) return []; throw e; }
}

async function admitTwoList(req, res) {
  const { ledger, tenant, core, scoping_id, submissions } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (core === "voting") return admitTenantVoting(req, res);
  if (core === "notes") return admitNotes(req, res);
  if (core === "membership") return admitMembership(req, res);
  const { DOMAINS, buildTwoListRelease, signTwoListRelease, admissionFailureCode } = require("./twoListPublication.cjs");
  if (!rpc || !TENANT_ID.test(String(tenant)) || !DOMAINS[core] || typeof scoping_id !== "string" || !scoping_id || !Array.isArray(submissions)) return res.status(400).json({ error: "Invalid admission request" });
  try {
    const recovering = submissions.some((e) => e?.data?.recovery_authorization !== undefined);
    const scope = `${tenant}/${core}/${scoping_id}`;
    const [snapshot, beacons, manifest, actions] = await Promise.all([ledgerQuery(rpc, `/${tenant}/${core}/records/${scoping_id}`), ledgerBeacons(rpc),
      recovering ? tenantManifest(ledger, tenant) : null, scopeAuthorityActions(rpc, tenant, core, scoping_id)]);
    const release = buildTwoListRelease({ core, tenant, snapshot, submissions, authorityPublicKey: PUBLIC_KEY_OBJ, beacons, reconcileKey: recovering ? tenantReconcileKey(manifest) : null,
      eligibility: { actions, ownersOf: ownersOf(ledger, scope) }, onAdmit: recordOwner(ledger, scope) });
    if (release.scoping_id !== scoping_id) return res.status(403).json({ error: "Scope mismatch" });
    return res.json(signTwoListRelease(core, release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (Number.isInteger(error.submissionIndex)) {
      const code = admissionFailureCode(error);
      console.warn("Two-list admission rejected: " + code);
      return res.status(403).json({ error: "Publication admission rejected", reason: code, submission_index: error.submissionIndex });
    }
    return res.status(error.notFound ? 404 : 503).json({ error: "Publication admission unavailable" });
  }
}

// -- The eligibility authority on a shared ledger's tenants ------------------
// Every core takes the tenant's delete-only authority (core
// protocol/eligibility): its manifest's governance.eligibility_authority key
// asks, this enclave co-signs with the participant's identity hash for the
// scope "<tenant>/<core>/<scope>". Named by document (Didit tenants) or by
// account subject (sign-in tenants). Store only for now: chat and cam entries
// carry per-entry identity hashes no naming reaches, and a tenant poll's gate
// doesn't yet read the ledger's actions (a restricted voter's ballot would
// stall its releases).
function tenantEligibilityKey(manifest) {
  const hex = String(manifest?.governance?.eligibility_authority?.public_key_hex || "").toLowerCase();
  if (!pqKey.PUB_HEX.test(hex)) return null;
  if ((manifest?.governance?.authority_keys || []).some((k) => String(k).toLowerCase() === hex)) return null;
  if (String(manifest?.deployment?.reconcile_authority?.public_key_hex || "").toLowerCase() === hex) return null;
  const key = eligibility.authorityKey(hex);
  return pqKey.sameKey(key, PUBLIC_KEY_OBJ) || pqKey.sameKey(key, POLL_KEY.publicKey) ? null : key;
}

// POST /eligibility/tenant/action {ledger, tenant, core, scoping_id, action_type,
// action_nonce, reason, target_commitment, referenced_action_id?, authority_sig,
// naming?, salt?}: the co-signed tx 15 for the authority to submit to
// /v1/<tenant>/<core>/tx.
app.post("/eligibility/tenant/action", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const body = req.body || {};
  const { ledger, tenant, core, scoping_id: scopingId } = body;
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc || !TENANT_ID.test(String(tenant || "")) || core !== "store" || typeof scopingId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(scopingId)) {
    return res.status(400).json({ error: "Invalid eligibility request" });
  }
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  const key = tenantEligibilityKey(manifest);
  if (!key) return res.status(501).json({ error: "This tenant delegates no eligibility authority" });
  const scope = `${tenant}/${core}/${scopingId}`;
  let verified;
  try { verified = eligibility.verifyRequest(body, scope, key); } catch (error) { return res.status(403).json({ error: error.message }); }
  try {
    const actions = await scopeAuthorityActions(rpc, tenant, core, scopingId);
    let identityHash;
    if (body.action_type === "restore") {
      const referenced = actions.find((a) => a.action_id === body.referenced_action_id);
      const active = referenced && eligibility.activeActions(actions).get(referenced.identity_hash);
      if (!active || active.action_id !== referenced.action_id || referenced.target_commitment !== body.target_commitment) return res.status(409).json({ error: "A restore must reference the participant's active action" });
      identityHash = referenced.identity_hash;
    } else {
      const naming = String(body.naming || "");
      const salt = /^[0-9a-f]{64}$/.test(String(body.salt || "")) ? Buffer.from(body.salt, "hex") : null;
      if (!salt || !naming || naming.length > 256 || eligibility.targetCommitment(naming, salt) !== body.target_commitment) return res.status(403).json({ error: "The naming does not open the target commitment" });
      const provider = manifest?.identity?.provider;
      const hashes = require("./identityHash.cjs");
      if (provider === "didit" && naming.startsWith("document:")) {
        identityHash = hashes.identityHashOf(naming.slice("document:".length), scope);
      } else if (provider === "none" && naming.startsWith("account:")) {
        const oidc = oidcEnrollment.oidcOf(manifest);
        if (!oidc) return res.status(403).json({ error: "This tenant names no sign-in (auth.oidc)" });
        identityHash = hashes.accountIdentityHashOf(oidc.issuer, naming.slice("account:".length), scope);
      } else {
        return res.status(400).json({ error: "Name the participant by document (Didit tenants) or by account (sign-in tenants)" });
      }
    }
    const transaction = eligibility.buildActionTx({ ...body, poll_id: scopingId }, identityHash, verified.request, PRIVATE_KEY_OBJ);
    try {
      await auditChain.append(`eligibility-actions/${new Date().toISOString()}-${verified.id}.json`, JSON.stringify({ scope, action_id: verified.id, action_type: body.action_type, timestamp: new Date().toISOString() }));
    } catch (err) { console.error("eligibility audit log error:", err.message); }
    return res.json(transaction);
  } catch {
    return res.status(503).json({ error: "Eligibility authority unavailable" });
  }
});

// POST /eligibility/tenant/flush {ledger, tenant, core: "store", scoping_id,
// issued_at, authority_sig}: a release that only removes the scope's rescinded
// participants with their entries (the only release a paused scope takes).
app.post("/eligibility/tenant/flush", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { ledger, tenant, core, scoping_id: scopingId, issued_at: issuedAt, authority_sig: sig } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  const now = Math.floor(Date.now() / 1000);
  if (!rpc || !TENANT_ID.test(String(tenant || "")) || core !== "store" || typeof scopingId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(scopingId) ||
    !Number.isSafeInteger(issuedAt) || Math.abs(now - issuedAt) > 300) return res.status(400).json({ error: "Invalid flush request" });
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  const key = manifest && tenantEligibilityKey(manifest);
  const scope = `${tenant}/${core}/${scopingId}`;
  if (!key || !pqKey.verify(key, eligibility.flushMessage(scope, issuedAt), sig)) return res.status(403).json({ error: "Invalid eligibility authority signature" });
  const { buildTwoListRelease, signTwoListRelease } = require("./twoListPublication.cjs");
  try {
    const [snapshot, beacons, actions] = await Promise.all([ledgerQuery(rpc, `/${tenant}/${core}/records/${scopingId}`), ledgerBeacons(rpc), scopeAuthorityActions(rpc, tenant, core, scopingId)]);
    const release = buildTwoListRelease({ core, tenant, snapshot, submissions: [], authorityPublicKey: PUBLIC_KEY_OBJ, beacons,
      eligibility: { actions, ownersOf: ownersOf(ledger, scope), removalOnly: true } });
    return res.json(signTwoListRelease(core, release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (error.message === "Nothing to remove") return res.status(409).json({ error: "Nothing to remove" });
    return res.status(error.notFound ? 404 : 503).json({ error: "Eligibility flush unavailable" });
  }
});

// -- Wire notes (notesPublication.cjs; core domain/state/shynotes) ----------
// The holder seal and holder-hash keys come from the root seed, so addresses
// and List 2 entries stay valid across restarts and the parallel-unit swap.
const NOTES = require("./notesPublication.cjs");
const NOTES_CTX = { keys: NOTES.notesKeys(ROOT_SEED), publicKey: PUBLIC_KEY_OBJ, privateKey: PRIVATE_KEY_OBJ };

// One asset's notes: the scope is the asset id; the gate reads the records,
// the pending issuances, recent block hashes, the tenant's authority keys, the
// spent nullifiers, whether each named note root is one the chain held, and
// the member registry's current roots, all from the ledger itself.
async function admitNotes(req, res) {
  const { ledger, tenant, scoping_id, submissions } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc || !TENANT_ID.test(String(tenant)) || typeof scoping_id !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(scoping_id) || !Array.isArray(submissions)) return res.status(400).json({ error: "Invalid admission request" });
  try {
    const named = [...new Set(submissions.map((e) => e?.data?.notes_root).filter((r) => typeof r === "string" && /^[0-9a-f]{64}$/.test(r)))].slice(0, 64);
    const [snapshot, issuances, beacons, manifest, nullifiers, registry, known] = await Promise.all([
      ledgerQuery(rpc, `/${tenant}/notes/records/${scoping_id}`), ledgerQuery(rpc, `/${tenant}/notes/issuances/${scoping_id}`), ledgerBeacons(rpc), tenantManifest(ledger, tenant),
      ledgerQuery(rpc, `/${tenant}/notes/nullifiers/${scoping_id}`), ledgerQuery(rpc, `/${tenant}/members/registry`).catch(() => ({ roots: [] })),
      Promise.all(named.map((r) => ledgerQuery(rpc, `/${tenant}/notes/root/${scoping_id}/${r}`).then((k) => (k?.known ? r : null))))]);
    const chain = { nullifiers: new Set(nullifiers || []), notesRoots: new Set(known.filter(Boolean)), registryRoots: new Set(registry?.roots || []) };
    const release = NOTES.buildNotesRelease({ tenant, asset_id: scoping_id, snapshot, issuances, envelopes: submissions,
      authorityKeys: manifest?.governance?.authority_keys || [], beacons, chain }, NOTES_CTX);
    return res.json(NOTES.signNotesRelease(release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (Number.isInteger(error.submissionIndex)) {
      const code = NOTES.admissionFailureCode(error);
      console.warn("Notes admission rejected: " + code);
      return res.status(403).json({ error: "Publication admission rejected", reason: code, submission_index: error.submissionIndex });
    }
    if (error.message === "Nothing to publish") return res.status(409).json({ error: "Nothing to publish" });
    return res.status(error.notFound ? 404 : 503).json({ error: "Publication admission unavailable" });
  }
}

// POST /split-key {ledger, tenant, scope, kem_pub, ...proof}: a key split
// between this enclave and the tenant's reconciling authority, so neither
// alone holds it: this enclave's half, and a ticket for the RA's half (sealed
// by the RA to kem_pub, a one-time ML-KEM-768 key of the device). The scope
// says what the key is for (NOTES.splitKeyScope): "<tenant>/notes/wire" (a
// person's wire key), "<tenant>/store/<bucket>/seal" (a store's default
// sealer: the device seals with it, the server keeps only ciphertext) or
// "<tenant>/mail/seal" (a mail account's owner key: its mailboxes' keys are
// derived from it on the device, with the account's passkey part). The
// proof is the tenant's identity source for that scope: an ID token from its
// sign-in (identity.provider "none"), or a Didit device proof (provider
// "didit", MAC'd for that scope). The half and the ticket's pseudonym are
// keyed per scope. Served only over Oblivious HTTP: the half never crosses a
// relay readable. POST /notes/wire is the same with the wire scope.
async function splitKey(req, res, scopeOf) {
  res.set("Cache-Control", "no-store");
  if (req.socket.localPort !== OHTTP_INNER_PORT) return res.status(403).json({ error: "Split keys are served only over Oblivious HTTP", code: "sealed_only" });
  const { ledger, tenant, kem_pub: kemPub } = req.body || {};
  const dedicated = NOTES.dedicatedManifest(ledger, tenant);
  if ((!TWO_LIST_LEDGERS[ledger] && !dedicated) || !TENANT_ID.test(String(tenant || ""))) return res.status(400).json({ error: "Invalid key request" });
  const scope = scopeOf(tenant);
  if (!scope) return res.status(400).json({ error: "This scope has no split key", code: "scope_refused" });
  let manifest = dedicated;
  if (!dedicated) { try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); } }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  const hashes = require("./identityHash.cjs");
  let person;
  if (manifest?.identity?.provider === "none") {
    const acct = await signedInAccount(req, res, tenant, ledger);
    if (!acct) return;
    person = hashes.accountIdentityHashOf(acct.issuer, acct.sub, scope);
  } else if (manifest?.identity?.provider === "didit") {
    const { provenDocument } = require("./identusAdmission.cjs");
    const documentKey = provenDocument(db, { ...req.body, scope });
    if (!documentKey) return res.status(403).json({ error: "This device isn't enrolled with Didit for this tenant, or the request is stale", code: "device_not_enrolled" });
    person = hashes.identityHashOf(documentKey, scope);
  } else {
    return res.status(403).json({ error: "This tenant's identity provider has no split key", code: "scope_refused" });
  }
  try {
    return res.json({ half: NOTES.wireHalf(NOTES_CTX.keys, tenant, person), ticket: NOTES.wireTicket(NOTES_CTX.keys, tenant, person, kemPub, PRIVATE_KEY_OBJ) });
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
}
app.post("/split-key", (req, res) => splitKey(req, res, (tenant) => NOTES.splitKeyScope(tenant, req.body?.scope)));
app.post("/notes/wire", (req, res) => splitKey(req, res, NOTES.WIRE_SCOPE));

// POST /notes/address {ledger, tenant, kem_pub, spend_pub, identity_hash,
// idv_attestation_sig, proof}: a reusable receive address for a tenant whose
// ledger runs the notes core. Self-authenticating: the enrollment is this
// enclave's attestation for "<tenant>/notes/receive" (from /attest,
// /identus/attest or /enroll/wallet) and proof is the spend key's signature
// over the receive key, so browsers call it directly (browserCors.cjs).
app.post("/notes/address", async (req, res) => {
  const { ledger, tenant } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc || !TENANT_ID.test(String(tenant))) return res.status(400).json({ error: "Invalid address request" });
  try {
    await ledgerQuery(rpc, `/${tenant}/notes/assets`);
  } catch (error) {
    return error.notFound ? res.status(404).json({ error: "This tenant has no notes core" }) : res.status(503).json({ error: "Ledger unavailable" });
  }
  try {
    return res.json(NOTES.issueAddress({ ...req.body, tenant }, NOTES_CTX));
  } catch (error) {
    return res.status(403).json({ error: error.message || "Address refused" });
  }
});

// A shared ledger's tenant polls: Thumbprint's own separated release, built on
// the poll's inspection records read from the ledger itself, with enrollments
// signed for the full "tenant/voting/<poll>" scope. A recovery update needs the
// tenant's reconciling authority (its manifest's
// deployment.reconcile_authority.public_key_hex) to co-sign, as Thumbprint's does.
// -- The member registry (membershipPublication.cjs; core domain/state/membership.go)
// Thumbprint's relay sends {membership: true, submissions}; a shared ledger's
// API {ledger, tenant, core: "membership", scoping_id: "registry", submissions}.
async function admitMembership(req, res) {
  const M = require("./membershipPublication.cjs");
  const { ledger, tenant, submissions } = req.body || {};
  const shared = req.body?.membership !== true;
  const rpc = shared ? TWO_LIST_LEDGERS[ledger] : null;
  if (!Array.isArray(submissions) || (shared ? (!rpc || !TENANT_ID.test(String(tenant)) || req.body.scoping_id !== "registry") : !RELAY_BASE_URL)) return res.status(400).json({ error: "Invalid admission request" });
  try {
    let snapshot, beacons, enrollmentScope;
    if (shared) {
      [snapshot, beacons] = await Promise.all([ledgerQuery(rpc, `/${tenant}/members/registry`), ledgerBeacons(rpc)]);
      enrollmentScope = (c) => `${tenant}/membership/${c}`;
    } else {
      const base = RELAY_BASE_URL.replace(/\/$/, "");
      const [s, b] = await Promise.all([fetch(base + "/membership", { signal: AbortSignal.timeout(10000) }), fetch(base + "/beacons", { signal: AbortSignal.timeout(10000) })]);
      if (!s.ok || !b.ok) return res.status(503).json({ error: "Ledger snapshot unavailable" });
      [snapshot, beacons] = [await s.json(), await b.json()];
      enrollmentScope = (c) => `~membership:${c}`;
    }
    const release = M.buildMembershipRelease({ snapshot, submissions, authorityPublicKey: PUBLIC_KEY_OBJ, beacons, enrollmentScope });
    return res.json(M.signMembershipRelease(release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (Number.isInteger(error.submissionIndex)) {
      const code = M.admissionFailureCode(error);
      console.warn("Membership admission rejected: " + code);
      return res.status(403).json({ error: "Publication admission rejected", reason: code, submission_index: error.submissionIndex });
    }
    return res.status(error.notFound ? 404 : 503).json({ error: "Publication admission unavailable" });
  }
}

async function admitTenantVoting(req, res) {
  const { ledger, tenant, scoping_id, submissions } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  const { buildSeparatedRelease, signSeparatedRelease, admissionFailureCode } = require("./separatedPublication.cjs");
  if (!rpc || !TENANT_ID.test(String(tenant)) || typeof scoping_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(scoping_id) || !Array.isArray(submissions)) return res.status(400).json({ error: "Invalid admission request" });
  try {
    const [snapshot, beacons, manifest] = await Promise.all([ledgerQuery(rpc, `/${tenant}/voting/inspection/${scoping_id}`), ledgerBeacons(rpc), tenantManifest(ledger, tenant)]);
    const poll = JSON.parse(snapshot.records).poll;
    if (poll?.poll_id !== scoping_id) return res.status(403).json({ error: "Poll scope mismatch" });
    const raKey = tenantReconcileKey(manifest);
    const release = buildSeparatedRelease(snapshot, submissions, PUBLIC_KEY_OBJ, beacons, Math.floor(Date.now() / 1000), raKey, [], { enrollmentScope: `${tenant}/voting/${scoping_id}` });
    return res.json(signSeparatedRelease(release, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (Number.isInteger(error.submissionIndex)) {
      const code = admissionFailureCode(error);
      console.warn("Tenant voting admission rejected: " + code);
      return res.status(403).json({ error: "Publication admission rejected", reason: code, submission_index: error.submissionIndex });
    }
    return res.status(error.notFound ? 404 : 503).json({ error: "Publication admission unavailable" });
  }
}

// The tenant RA's co-signing key. It must not be one of the tenant's authority
// keys (Claim 56: the RA holds no canonical write authority), so a manifest
// that names the same key for both gets no recovery at all.
function tenantReconcileKey(manifest) {
  const hex = String(manifest?.deployment?.reconcile_authority?.public_key_hex || "").toLowerCase();
  if (!pqKey.PUB_HEX.test(hex)) return null;
  if ((manifest?.governance?.authority_keys || []).some((k) => String(k).toLowerCase() === hex)) return null;
  return pqKey.publicKeyFromHex(hex);
}

// POST /enroll/wallet {ledger, scope, device_pub_key, wallet_address, wallet_sig, issued_at}:
// the wallet's own signature proves ownership; only for tenants whose
// on-chain manifest names the wallet provider. Self-authenticating like /attest.
// Browsers enroll directly (the consumer's server never sees the wallet
// address); CORS for it is in browserCors.cjs. Same flow as Identus tenants:
// "<tenant>/recovery/holder" gives the holder_ref a tenant's grant names; a
// poll must exist on the ledger, a tenant with authority keys gates it by
// {grant}, and a weighted poll binds the grant's weight (a DAO's stake).
// -- Identus holders (identusProvider.cjs) -----------------------------------
// A tenant whose on-chain provider is "identus" admits a device key only when
// both hold: the device is Didit-enrolled for this tenant (the same proof as
// /attest, so new devices are approved by Didit, as everywhere), and the
// person presents the tenant's membership credential issued to them. The
// credential's holder_ref must be this person's recovery-scope identity_hash
// (what the tenant's issuer keyed it to), so a lent or stolen wallet is
// useless without its owner's enrolled device. identity_hash is the Didit
// one, over the full "tenant/core/id" scope. The tenant's Cloud Agent comes
// from IDENTUS_TENANTS (JSON: { "<tenant>": { "agent_url", "public_url"?,
// "schema_id"?, "api_key_secret" } }); the API key is read from the secret
// store at start. The issuer DID is the tenant's on-chain
// identity.issuer_did, never configuration.
const IDENTUS_TENANTS = (() => {
  try { return JSON.parse(process.env.IDENTUS_TENANTS || "{}"); } catch { console.error("IDENTUS_TENANTS is not JSON; ignored"); return {}; }
})();
const identusAgents = new Map(); // tenant -> { agentUrl, publicUrl, schemaId, apiKey }
const { createIdentusProvider, newChallenge } = require("./identusProvider.cjs");
const identusChallenges = require("./identusAdmission.cjs").createChallengeStore(db);

async function tenantManifest(ledger, tenant) {
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc || !TENANT_ID.test(String(tenant))) return null;
  try {
    return (await ledgerQuery(rpc, `/-/tenant/${tenant}`)).manifest || null;
  } catch (error) {
    if (error.notFound) return null;
    throw error;
  }
}

function identusProviderFor(ledger) {
  return createIdentusProvider({
    agentFor: (tenant) => identusAgents.get(tenant) || null,
    issuerDidFor: async (tenant) => (await tenantManifest(ledger, tenant))?.identity?.issuer_did || null,
  });
}

// The scope as the gate checks it: the full "tenant/<core>/<id>", so an
// attestation for one tenant's poll or entry can't be replayed in another's.
// A poll must exist in that tenant on the ledger.
async function identusScope(body) {
  const { ledger, scope, voter_pub_key } = body || {};
  if (typeof scope !== "string" || scope.length > 160 || typeof voter_pub_key !== "string" || !pqKey.PUB_HEX.test(voter_pub_key)) return { error: "Invalid request", status: 400 };
  const [tenant, core, id, extra] = scope.split("/");
  if (extra !== undefined || !TENANT_ID.test(tenant || "") || !id || !/^[A-Za-z0-9._:-]{1,128}$/.test(id) || !TWO_LIST_LEDGERS[ledger]) return { error: "Invalid ledger scope", status: 400 };
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return { error: "Ledger unavailable", status: 503 }; }
  if (!scopeAllowed(manifest?.identity?.provider, core, id, "identus")) return { error: "This tenant's identity provider does not use this scope", code: "scope_refused", status: 403 };
  let poll = null;
  if (core === "voting") {
    try { poll = await ledgerQuery(TWO_LIST_LEDGERS[ledger], `/${tenant}/voting/poll/${id}`); } catch (e) {
      return e.notFound ? { error: "No such poll in this tenant", code: "scope_refused", status: 403 } : { error: "Ledger unavailable", status: 503 };
    }
  }
  // The full scope, for every core: the gate verifies a tenant poll's
  // enrollments over "tenant/voting/<poll>" (admitTenantVoting).
  return { tenant, core, id, signedScope: scope, poll, manifest };
}

app.post("/identus/presentation-request", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const s = await identusScope(req.body);
  if (s.error) return res.status(s.status).json({ error: s.error, ...(s.code ? { code: s.code } : {}) });
  try {
    const challenge = newChallenge();
    const out = await identusProviderFor(req.body.ledger).requestPresentation({ tenant: s.tenant, challenge });
    identusChallenges.put({ presentationId: out.presentationId, challenge, tenant: s.tenant, scope: req.body.scope, voterPubKey: req.body.voter_pub_key });
    return res.json({ presentation_id: out.presentationId, invitation_url: out.invitationUrl });
  } catch (e) {
    if (e.code === "tenant_unconfigured") return res.status(403).json({ error: e.message, code: e.code });
    console.error("identus presentation-request error:", e.message);
    return res.status(503).json({ error: "Credential verification unavailable" });
  }
});

app.post("/identus/attest", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const timestamp = new Date().toISOString();
  const s = await identusScope(req.body);
  if (s.error) return res.status(s.status).json({ error: s.error, ...(s.code ? { code: s.code } : {}) });
  const { scope, voter_pub_key, presentation_id } = req.body;
  if (typeof presentation_id !== "string" || !/^[0-9a-f-]{36}$/.test(presentation_id)) return res.status(400).json({ error: "presentation_id is required" });
  const { tenantDevice, credentialIsTheirs } = require("./identusAdmission.cjs");
  // The device: Didit-enrolled under this tenant's Didit application.
  const documentKey = tenantDevice(db, s.tenant, req.body);
  if (!documentKey) {
    await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: "device_not_enrolled", httpStatus: 403 });
    return res.status(403).json({ error: "This device isn't enrolled with Didit for this tenant, or the request is stale", code: "device_not_enrolled" });
  }
  // The credential: verified, unrevoked, and issued to this person.
  const challenge = identusChallenges.get({ presentationId: presentation_id, tenant: s.tenant, scope, voterPubKey: voter_pub_key });
  if (!challenge) return res.status(403).json({ error: "No open proof request for this key and scope; ask for a new one", code: "challenge_mismatch" });
  let holderRef;
  try {
    holderRef = await identusProviderFor(req.body.ledger).verifiedHolder({ tenant: s.tenant, presentationId: presentation_id, challenge });
  } catch (e) {
    if (e.code === "not_verified" && e.pending) return res.status(202).json({ status: "pending" });
    identusChallenges.drop(presentation_id);
    if (["not_verified", "challenge_mismatch", "holder_mismatch", "no_credential", "revoked", "expired", "tenant_unconfigured"].includes(e.code)) {
      await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: e.code, httpStatus: 403 });
      return res.status(403).json({ error: e.message, code: e.code });
    }
    console.error("identus attest error:", e.message);
    return res.status(503).json({ error: "Credential verification unavailable" });
  }
  identusChallenges.drop(presentation_id); // one answer per proof request
  const { identityHashOf } = require("./identityHash.cjs");
  if (!credentialIsTheirs(documentKey, s.tenant, holderRef)) {
    await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: "credential_not_yours", httpStatus: 403 });
    return res.status(403).json({ error: "This credential was issued to someone else", code: "credential_not_yours" });
  }
  // A tenant with its own authority keys gates its polls by grant: the
  // authority (deciding as the tenant's roles allow) signed that this person
  // may take part in this poll, and with what weight.
  const { grantFor } = require("./tenantGrants.cjs");
  let grant = null;
  if (s.core === "voting" && (s.manifest?.governance?.authority_keys || []).length) {
    try {
      grant = grantFor(req.body.grant, { tenant: s.tenant, scope, authorityKeys: s.manifest.governance.authority_keys, weighted: s.poll?.weighted === true });
    } catch (e) {
      await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: "grant_refused", httpStatus: 403 });
      return res.status(403).json({ error: e.message, code: "grant_refused" });
    }
    if (!credentialIsTheirs(documentKey, s.tenant, grant.holder_ref)) {
      await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: "grant_not_yours", httpStatus: 403 });
      return res.status(403).json({ error: "This grant was issued to someone else", code: "grant_not_yours" });
    }
  }
  const identityHash = identityHashOf(documentKey, scope);
  const weight = s.poll?.weighted === true ? grant.weight : undefined;
  const digest = require("./separatedPublication.cjs").enrollmentMessage(voter_pub_key, s.signedScope, identityHash, weight);
  const signature = crypto.sign(null, digest, PRIVATE_KEY_OBJ);
  // As for /attest: the record says a key was signed for this tenant's scope, not whose.
  await logAttestRequest({ timestamp, path: "identus", tenant: s.tenant, outcome: "signed", httpStatus: 200 });
  return res.json({ idv_attestation_sig: signature.toString("hex"), identity_hash: identityHash, voter_pub_key, signed_scope: s.signedScope, ...(weight === undefined ? {} : { weight }) });
});

// A Didit tenant's reinstatement needs a device credential enrolled in the
// last 15 minutes (a fresh scan): /membership/reinstate. The old per-key route
// (/attest/tenant/reinstate) is gone: a suspended device is a suspended
// registry leaf, reinstated on chain with the gate's and the RA's signatures.
const DEVICE_REINSTATE_FRESH_MS = 15 * 60 * 1000;

// POST /recovery/tenant/authorize -- a tenant's recovery write, after an erase
// lost the key that owns an entry. One route for every core: voting (a poll's
// ballot update, Thumbprint's contract) and the two-list cores (store, chat: a
// replace or withdraw, the two-list contract). The identity approval, as for
// Thumbprint (voteRecovery.cjs): the device proves its Didit enrollment for
// this tenant with its new key, and the enclave checks that the person's
// identity_hash for this scope is a participant and that old_submission_id is
// a live entry. It can't tell whose entry that is: the tenant's reconciling
// authority (its manifest's deployment.reconcile_authority.public_key_hex,
// kept apart from the tenant authority) holds that linkage and adds the
// reconciliation co-signature only if old_submission_id is this
// identity_hash's. Valid 180 s, bound to the old id, the new key, nonce and
// payload (voting: choices).
const RECOVERABLE_TWO_LIST = ["store", "chat"];
app.post("/recovery/tenant/authorize", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { ledger, scope, data, op } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  const [tenant, core, scopingId, extra] = typeof scope === "string" ? scope.split("/") : [];
  const hex32 = (v) => /^[0-9a-f]{64}$/.test(String(v));
  const voting = core === "voting";
  const shapeOk = voting
    ? data && data.voter_pub_key === req.body.voter_pub_key && hex32(data.new_submission_nonce) && Array.isArray(data.new_choices)
    : RECOVERABLE_TWO_LIST.includes(core) && ["replace", "withdraw"].includes(op) && data && data.device_pub_key === req.body.voter_pub_key && hex32(data.submission_nonce) &&
      (op === "withdraw" || typeof data.payload_json === "string");
  if (!rpc || !shapeOk || extra !== undefined || !TENANT_ID.test(tenant || "") || data.scoping_id !== scopingId || !hex32(data.identity_hash) || !hex32(data.old_submission_id)) {
    return res.status(400).json({ error: "Invalid recovery request" });
  }
  // Sign-in tenants (identity.provider "none" with auth.oidc: store-family
  // configs) prove the account with its ID token, two-list cores only; Didit
  // tenants prove the device credential with the new key.
  let expected;
  if (req.body.id_token !== undefined && !voting) {
    let m;
    try { m = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
    if (m?.identity?.provider !== "none") return res.status(403).json({ error: "This tenant's identity is not its sign-in", code: "scope_refused" });
    const acct = await signedInAccount(req, res, tenant, ledger);
    if (!acct) return;
    expected = require("./identityHash.cjs").accountIdentityHashOf(acct.issuer, acct.sub, scope);
  } else {
    const { tenantDevice } = require("./identusAdmission.cjs");
    const documentKey = tenantDevice(db, tenant, req.body);
    if (!documentKey) return res.status(403).json({ error: "This device isn't enrolled with Didit for this tenant, or the request is stale", code: "device_not_enrolled" });
    expected = require("./identityHash.cjs").identityHashOf(documentKey, scope);
  }
  if (expected !== data.identity_hash) return res.status(403).json({ error: "Recovery identity mismatch", code: "identity_mismatch" });
  try {
    const [snapshot, manifest] = await Promise.all([ledgerQuery(rpc, voting ? `/${tenant}/voting/inspection/${scopingId}` : `/${tenant}/${core}/records/${scopingId}`), tenantManifest(ledger, tenant)]);
    const records = JSON.parse(snapshot.records);
    if (!tenantReconcileKey(manifest)) return res.status(409).json({ error: "This tenant has no reconciling authority, so it has no recovery", code: "no_reconciling_authority" });
    const participants = voting ? records.voters : records.participants;
    const live = voting ? records.votes.map((v) => v.ballot_id) : records.submissions.map((e) => e.submission_id);
    if (!participants.some((v) => v.identity_hash === data.identity_hash)) return res.status(404).json({ error: "No active entry exists for this participant", code: "no_ballot" });
    if (!live.includes(data.old_submission_id)) return res.status(409).json({ error: "Recovery target changed; retry", code: "target_changed" });
    const approvals = require("./recoveryAuthorizations.cjs");
    return res.json(voting ? approvals.createRecoveryApproval(data, data.old_submission_id, "", PRIVATE_KEY_OBJ)
      : approvals.createTwoListRecoveryApproval(core, op, data, PRIVATE_KEY_OBJ));
  } catch (e) {
    return res.status(e.notFound ? 404 : 503).json({ error: "Recovery lookup unavailable" });
  }
});

app.post("/enroll/wallet", async (req, res) => {
  const { ledger, scope } = req.body || {};
  const [tenant, core, id, extra] = typeof scope === "string" ? scope.split("/") : [];
  if (!TWO_LIST_LEDGERS[ledger] || !TENANT_ID.test(tenant || "") || extra !== undefined) return res.status(400).json({ error: "Invalid enrollment request" });
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  if (manifest?.identity?.provider !== "wallet") return res.status(403).json({ error: "This tenant does not use wallet identity" });
  if (!scopeAllowed("wallet", core, id, "wallet")) return res.status(403).json({ error: "This tenant's identity provider does not use this scope", code: "scope_refused" });
  const wallet = require("./walletEnrollment.cjs");
  // A poll, as for Identus tenants (identusScope): it must exist in this
  // tenant; a tenant with authority keys gates it by grant, and a weighted
  // poll binds the grant's weight into the enrollment.
  let weight;
  if (core === "voting") {
    let poll;
    try { poll = await ledgerQuery(TWO_LIST_LEDGERS[ledger], `/${tenant}/voting/poll/${id}`); } catch (e) {
      return e.notFound ? res.status(403).json({ error: "No such poll in this tenant", code: "scope_refused" }) : res.status(503).json({ error: "Ledger unavailable" });
    }
    const authorityKeys = manifest?.governance?.authority_keys || [];
    if (authorityKeys.length || poll?.weighted === true) {
      const { grantFor } = require("./tenantGrants.cjs");
      let grant;
      try {
        grant = grantFor(req.body.grant, { tenant, scope, authorityKeys, weighted: poll?.weighted === true });
      } catch (e) {
        return res.status(403).json({ error: e.message, code: "grant_refused" });
      }
      // The grant names this wallet's holder_ref, or it isn't theirs. The
      // wallet's signature over this enrollment is checked in enrollWallet.
      const given = Buffer.from(String(grant.holder_ref)), expected = Buffer.from(wallet.walletHolderRef(String(req.body.wallet_address || ""), tenant));
      if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return res.status(403).json({ error: "This grant was issued to someone else", code: "grant_not_yours" });
      if (poll?.weighted === true) weight = grant.weight;
    }
  }
  try {
    return res.json(wallet.enrollWallet(req.body, PRIVATE_KEY_OBJ, undefined, { weight }));
  } catch (error) {
    return res.status(403).json({ error: error.message });
  }
});

// POST /enroll/oidc {ledger, scope, device_pub_key, id_token, grant?}: for
// tenants that verify no one (identity.provider "none") and name a sign-in
// (auth.oidc). The enclave verifies the account's ID token against the
// issuer's keys; the subject stays here (oidcEnrollment.cjs). Self-
// authenticating like /attest; browsers enroll directly (browserCors.cjs).
// Polls as for wallet tenants: the poll must exist, authority keys gate it by
// grant (whose holder_ref is this account's "<tenant>/recovery/holder"
// identity), and a weighted poll binds the grant's weight.
app.post("/enroll/oidc", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { ledger, scope } = req.body || {};
  const [tenant, core, id, extra] = typeof scope === "string" ? scope.split("/") : [];
  if (!TWO_LIST_LEDGERS[ledger] || !TENANT_ID.test(tenant || "") || extra !== undefined) return res.status(400).json({ error: "Invalid enrollment request" });
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  const oidc = oidcEnrollment.oidcOf(manifest);
  if (manifest?.identity?.provider !== "none" || !oidc) return res.status(403).json({ error: "This tenant does not enroll by sign-in alone" });
  if (!scopeAllowed("none", core, id, "oidc")) return res.status(403).json({ error: "This tenant's identity provider does not use this scope", code: "scope_refused" });
  let sub;
  try {
    sub = oidcEnrollment.verifyIdToken(req.body.id_token, oidc, await issuerKeys(oidc.issuer));
  } catch (error) {
    return res.status(error.message === "Sign-in keys unavailable" ? 503 : 403).json({ error: error.message, code: "account_unproven" });
  }
  let weight;
  if (core === "voting") {
    let poll;
    try { poll = await ledgerQuery(TWO_LIST_LEDGERS[ledger], `/${tenant}/voting/poll/${id}`); } catch (e) {
      return e.notFound ? res.status(403).json({ error: "No such poll in this tenant", code: "scope_refused" }) : res.status(503).json({ error: "Ledger unavailable" });
    }
    const authorityKeys = manifest?.governance?.authority_keys || [];
    if (authorityKeys.length || poll?.weighted === true) {
      const { grantFor } = require("./tenantGrants.cjs");
      let grant;
      try {
        grant = grantFor(req.body.grant, { tenant, scope, authorityKeys, weighted: poll?.weighted === true });
      } catch (e) {
        return res.status(403).json({ error: e.message, code: "grant_refused" });
      }
      const given = Buffer.from(String(grant.holder_ref)), expected = Buffer.from(oidcEnrollment.accountHolderRef(oidc.issuer, sub, tenant));
      if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return res.status(403).json({ error: "This grant was issued to someone else", code: "grant_not_yours" });
      if (poll?.weighted === true) weight = grant.weight;
    }
  }
  try {
    return res.json(oidcEnrollment.enrollAccount(req.body, { issuer: oidc.issuer, sub }, PRIVATE_KEY_OBJ, { weight }));
  } catch (error) {
    return res.status(403).json({ error: error.message });
  }
});

// POST /mail/key {ledger, tenant, mailbox_id, version, id_token}: a mail or
// key entry's private keys, re-derived for the signed-in account that owns
// them (mailKeys.cjs). Sealed requests only: Cloudflare terminates TLS in
// front of this service, so a plain request would show it the ID token and a
// plain response the keys. Requests opened by the Oblivious HTTP gateway
// arrive on its loopback-only listener.
const mailKeys = require("./mailKeys.cjs");
mailKeys.configureMailKeys(ROOT_SEED);
app.post("/mail/key", async (req, res) => {
  res.set("Cache-Control", "no-store");
  if (req.socket.localPort !== OHTTP_INNER_PORT) return res.status(403).json({ error: "Mailbox keys are served only over Oblivious HTTP", code: "sealed_only" });
  const { ledger, tenant, mailbox_id: mailboxId, version } = req.body || {};
  if (!TWO_LIST_LEDGERS[ledger] || !TENANT_ID.test(tenant || "") || !mailKeys.MAILBOX.test(mailboxId || "") || !Number.isInteger(version)) {
    return res.status(400).json({ error: "Invalid mailbox key request" });
  }
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  const oidc = oidcEnrollment.oidcOf(manifest);
  if (manifest?.identity?.provider !== "none" || !oidc) return res.status(403).json({ error: "This tenant does not anchor mailboxes to a sign-in" });
  let sub;
  try {
    sub = oidcEnrollment.verifyIdToken(req.body.id_token, oidc, await issuerKeys(oidc.issuer));
  } catch (error) {
    return res.status(error.message === "Sign-in keys unavailable" ? 503 : 403).json({ error: error.message, code: "account_unproven" });
  }
  try {
    return res.json(mailKeys.mailboxKeys(oidc.issuer, sub, tenant, mailboxId, version));
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
});

// The signed-in account behind an ID token from the tenant's own sign-in
// (auth.oidc), for /entry/owner on sign-in tenants.
async function signedInAccount(req, res, tenant, ledger) {
  if (!TWO_LIST_LEDGERS[ledger] || !TENANT_ID.test(tenant || "")) { res.status(400).json({ error: "Invalid request" }); return null; }
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { res.status(503).json({ error: "Ledger unavailable" }); return null; }
  if (manifest === null) { res.status(404).json({ error: "Unknown tenant" }); return null; }
  const oidc = oidcEnrollment.oidcOf(manifest);
  if (!oidc) { res.status(403).json({ error: "This tenant names no sign-in (auth.oidc)" }); return null; }
  try {
    return { issuer: oidc.issuer, sub: oidcEnrollment.verifyIdToken(req.body.id_token, oidc, await issuerKeys(oidc.issuer)) };
  } catch (error) {
    res.status(error.message === "Sign-in keys unavailable" ? 503 : 403).json({ error: error.message, code: "account_unproven" });
    return null;
  }
}

// POST /entry/owner {ledger, scope, submission_id, ...proof}: whether the
// person presenting proves they own one per-entry entry (a cam stream, a
// chat message), recomputed now, nothing stored: the entry's identity hash is
// over its own public submission id (enrollments name it, the gate checks
// it), so a fresh proof finds it again on any device. The proof is the
// tenant's: an ID token from its sign-in (identity.provider "none" with
// auth.oidc) or a Didit device proof (provider "didit"; a phone that lost
// its keys re-verifies first). Answers a statement signed by this enclave,
// valid 5 minutes, that a consumer's server checks with the enclave's public
// key (shyconfig identity.issuer_pubkey_hex); 404 when it isn't theirs.
const ENTRY_OWNER_TTL_S = 300;
function entryOwnerDigest(statement) {
  return crypto.createHash("sha256").update("shyware-entry-owner-v1\0" + statement).digest();
}
app.post("/entry/owner", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { ledger, scope, submission_id: one, submission_ids: many } = req.body || {};
  const rpc = TWO_LIST_LEDGERS[ledger];
  const [tenant, core, scopingId, extra] = typeof scope === "string" ? scope.split("/") : [];
  // One entry, or (a new device finding its own) up to 256 at once: the owned ones come back.
  const ids = many === undefined ? [one] : many;
  if (!rpc || !TENANT_ID.test(tenant || "") || !["cam", "chat"].includes(core) || !scopingId || extra !== undefined ||
    !Array.isArray(ids) || !ids.length || ids.length > 256 || ids.some((id) => !/^[0-9a-f]{64}$/.test(String(id)))) {
    return res.status(400).json({ error: "Invalid ownership request" });
  }
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
  if (manifest === null) return res.status(404).json({ error: "Unknown tenant" });
  const provider = manifest?.identity?.provider;
  const hashes = require("./identityHash.cjs");
  let identityHashFor;
  if (provider === "none") {
    const acct = await signedInAccount(req, res, tenant, ledger);
    if (!acct) return;
    identityHashFor = (id) => hashes.accountIdentityHashOf(acct.issuer, acct.sub, scope, id);
  } else if (provider === "didit") {
    // /attest's rule (any Didit-enrolled device): ownership answers only the
    // identity hash /attest would compute for this device and entry.
    const { provenDocument } = require("./identusAdmission.cjs");
    const documentKey = provenDocument(db, { ...req.body, scope });
    if (!documentKey) return res.status(403).json({ error: "This device isn't enrolled with Didit for this tenant, or the request is stale", code: "device_not_enrolled" });
    identityHashFor = (id) => hashes.identityHashOf(documentKey, `${scope}\n${id}`);
  } else {
    return res.status(403).json({ error: "This tenant's identity provider has no per-entry ownership", code: "scope_refused" });
  }
  let records;
  try { records = JSON.parse((await ledgerQuery(rpc, `/${tenant}/${core}/records/${scopingId}`)).records); } catch (e) {
    return res.status(e.notFound ? 404 : 503).json({ error: "Records unavailable" });
  }
  const live = new Set((records.submissions || []).map((e) => e.submission_id));
  const participants = new Set((records.participants || []).map((p) => p.identity_hash));
  const expiresAt = Math.floor(Date.now() / 1000) + ENTRY_OWNER_TTL_S;
  const owned = ids.filter((id) => live.has(id) && participants.has(identityHashFor(id))).map((id) => {
    const statement = JSON.stringify({ contract: "shyware-entry-owner-v1", ledger, scope, submission_id: id, expires_at: expiresAt });
    return { submission_id: id, statement, signature: crypto.sign(null, entryOwnerDigest(statement), PRIVATE_KEY_OBJ).toString("base64") };
  });
  if (many !== undefined) return res.json({ owned });
  if (!owned.length) return res.status(404).json({ error: "Not your entry", code: "not_owner" });
  return res.json({ statement: owned[0].statement, signature: owned[0].signature });
});

// Thumbprint's own chain keeps its member registry on the relay's ledger (core
// domain/state membership.go, GET <relay>/membership); a shared ledger's
// tenants in their members core (/<tenant>/members/registry).
const THUMBPRINT_REGISTRY = "thumbprint";
const MEMBERSHIP_SCOPE = "~membership:";
function isThumbprintRegistry(ledger, tenant) {
  return ledger === THUMBPRINT_REGISTRY && tenant === THUMBPRINT_REGISTRY && Boolean(RELAY_BASE_URL);
}
function knownRegistry(ledger, tenant) {
  return isThumbprintRegistry(ledger, tenant) || Boolean(TWO_LIST_LEDGERS[ledger]);
}
async function registrySnapshot(ledger, tenant) {
  if (isThumbprintRegistry(ledger, tenant)) {
    const r = await fetch(RELAY_BASE_URL.replace(/\/$/, "") + "/membership", { signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw Object.assign(new Error("Registry unavailable"), { notFound: r.status === 404 });
    return r.json();
  }
  const rpc = TWO_LIST_LEDGERS[ledger];
  if (!rpc) throw Object.assign(new Error("Unknown ledger"), { notFound: true });
  return ledgerQuery(rpc, `/${tenant}/members/registry`);
}

// The person behind a registry request, by the tenant's identity source, as
// for registering: an ID token from its sign-in (provider "none") or a Didit
// device proof. Returns memberOf(C), the identity hash the person's
// registration of C carries ("<tenant>/membership/<C>"), or null after
// answering. Only this enclave can tell which registrations are a person's.
async function registryPerson(req, res, ledger, tenant, { fresh = false } = {}) {
  const hashes = require("./identityHash.cjs");
  if (isThumbprintRegistry(ledger, tenant)) {
    // Thumbprint's registrations carry identityHashOf(document, "~membership:<C>")
    // (/attest for scope "~membership:<C>"), proven by the phone's Didit device
    // secret; its reinstatement is the portrait-matched scan (/recovery/device/reinstate).
    if (fresh) { res.status(403).json({ error: "Thumbprint reinstates devices after its portrait-matched scan", code: "portrait_scan_required" }); return null; }
    const { provenDocument } = require("./identusAdmission.cjs");
    const documentKey = provenDocument(db, { ...req.body, scope: `${MEMBERSHIP_SCOPE}registry` });
    if (!documentKey) { res.status(403).json({ error: "This device isn't enrolled with Didit, or the request is stale", code: "device_not_enrolled" }); return null; }
    return (c) => hashes.identityHashOf(documentKey, MEMBERSHIP_SCOPE + c);
  }
  let manifest;
  try { manifest = await tenantManifest(ledger, tenant); } catch { res.status(503).json({ error: "Ledger unavailable" }); return null; }
  if (manifest === null) { res.status(404).json({ error: "Unknown tenant" }); return null; }
  const scopeOf = (c) => `${tenant}/membership/${c}`;
  if (manifest?.identity?.provider === "none") {
    const acct = await signedInAccount(req, res, tenant, ledger);
    if (!acct) return null;
    return (c) => hashes.accountIdentityHashOf(acct.issuer, acct.sub, scopeOf(c));
  }
  if (manifest?.identity?.provider === "didit") {
    const { provenDocument } = require("./identusAdmission.cjs");
    const documentKey = provenDocument(db, { ...req.body, scope: `${tenant}/membership/registry` });
    if (!documentKey) { res.status(403).json({ error: "This device isn't enrolled with Didit for this tenant, or the request is stale", code: "device_not_enrolled" }); return null; }
    // Reinstating needs a fresh scan: a suspended phone still holds its old
    // credential, and a browser a phone approved doesn't count.
    const row = fresh && db.prepare("SELECT created_at, delegated_from FROM device_secrets WHERE device_id = ?").get(req.body.device_id);
    if (fresh && (!row || row.delegated_from || !(Date.now() - Date.parse(row.created_at) <= DEVICE_REINSTATE_FRESH_MS))) {
      res.status(428).json({ error: "A fresh verification is required", code: "fresh_scan_required" });
      return null;
    }
    return (c) => hashes.identityHashOf(documentKey, scopeOf(c));
  }
  res.status(403).json({ error: "This tenant's identity provider has no device registry", code: "scope_refused" });
  return null;
}

function registryRequest(req, res, verb) {
  const { ledger, tenant, keep } = req.body || {};
  const chosen = req.body?.[verb];
  const list = chosen !== undefined ? chosen : keep;
  if (!knownRegistry(ledger, tenant) || !TENANT_ID.test(String(tenant || "")) || (chosen === undefined) === (keep === undefined) || !Array.isArray(list) || list.length > 256 ||
    list.some((c) => !/^[0-9a-f]{64}$/.test(String(c))) || (chosen !== undefined && !list.length)) {
    res.status(400).json({ error: `Invalid ${verb} request` });
    return null;
  }
  const set = new Set(list);
  return { ledger, tenant, pick: (c) => (chosen !== undefined ? set.has(c) : !set.has(c)) };
}

// POST /membership/suspend {ledger, tenant, suspend: [C] | keep: [C], ...proof}:
// a person suspends their own devices (core protocol/registry Suspend, tx 17,
// reason "owner"), e.g. every device but this one after a theft. The signed
// tx goes back to the caller, who posts it to /v1/<tenant>/members/tx. The
// devices stay registered and count again after a reinstatement.
app.post("/membership/suspend", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const r = registryRequest(req, res, "suspend");
  if (!r) return;
  const memberOf = await registryPerson(req, res, r.ledger, r.tenant);
  if (!memberOf) return;
  const M = require("./membershipPublication.cjs");
  try {
    const snapshot = await registrySnapshot(r.ledger, r.tenant);
    return res.json(M.signMembershipSuspension(M.buildMembershipSuspension({ snapshot, memberOf, pick: r.pick, reason: "owner" }), PRIVATE_KEY_OBJ));
  } catch (error) {
    if (error.message === "Nothing to suspend") return res.status(404).json({ error: "None of these registrations are yours, or they're already suspended", code: "not_owner" });
    if (error.message === "Too many registrations at once") return res.status(400).json({ error: error.message });
    return res.status(error.notFound ? 404 : 503).json({ error: "Registry unavailable" });
  }
});

// POST /membership/reinstate {ledger, tenant, reinstate: [C] | keep: [C], ...proof}:
// after the person's identity check, the gate's signature over their chosen
// suspended devices (core protocol/registry Reinstate, tx 19), whoever or
// whatever suspended them. The tenant's RA co-signs the same message once
// (@shyware/sdk reconcilingAuthority, <prefix>/membership-reinstate) and the
// device posts {type: 19, data: {reinstatement, reconciliation_signature},
// signature}. Neither the enclave nor the RA alone reinstates a device.
app.post("/membership/reinstate", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const r = registryRequest(req, res, "reinstate");
  if (!r) return;
  const memberOf = await registryPerson(req, res, r.ledger, r.tenant, { fresh: true });
  if (!memberOf) return;
  const M = require("./membershipPublication.cjs");
  try {
    const snapshot = await registrySnapshot(r.ledger, r.tenant);
    const reinstatement = M.buildMembershipReinstatement({ snapshot, memberOf, pick: r.pick });
    deviceBindings.markReinstated(r.ledger, r.tenant, reinstatement.commitments);
    return res.json(M.signMembershipReinstatement(reinstatement, PRIVATE_KEY_OBJ));
  } catch (error) {
    if (error.message === "Nothing to reinstate") return res.status(404).json({ error: "None of these registrations are yours and suspended", code: "not_suspended" });
    if (error.message === "Too many registrations at once") return res.status(400).json({ error: error.message });
    return res.status(error.notFound ? 404 : 503).json({ error: "Registry unavailable" });
  }
});

// -- Device memory on the registry (deviceBindings.cjs) ---------------------
const DB_ = require("./deviceBindings.cjs");
const DEVICE_MEMORY_KEYS = DB_.relayKeys(process.env.DEVICE_MEMORY_KEYS, process.env.DEVICE_STATUS_KEYS);
const deviceBindings = DB_.install(db);
function relayStatementOr(res, body, op) {
  try { return DB_.relayStatement(DEVICE_MEMORY_KEYS, body?.statement, body?.sig, op); } catch (e) { res.status(e.status || 400).json({ error: e.message }); return null; }
}

// POST /membership/bind {ledger, tenant, commitment, key_token, key_token_sig, ...proof}
// over OHTTP: the device ties its App Attest key (the relay's signed key
// token) to its own registry leaf (the person's proof, as for suspending).
// Sent as part of registering, before the registration is published: the
// binding records the identity hash this person's registration of the leaf
// will carry, and counts only once the registry lists it (deviceBindings
// published). Until then the relay refuses the key, so a registered device is
// never left unbound. One binding per key; the relay never learns the leaf.
app.post("/membership/bind", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { ledger, tenant, commitment } = req.body || {};
  const M = require("./membershipPublication.cjs");
  if (!knownRegistry(ledger, tenant) || !TENANT_ID.test(String(tenant || "")) || !M.canonicalCommitment(String(commitment || ""))) return res.status(400).json({ error: "Invalid bind request" });
  const token = relayStatementOr(res, { statement: req.body.key_token, sig: req.body.key_token_sig }, "key");
  if (!token) return;
  if (token.ledger !== ledger || token.tenant !== tenant) return res.status(403).json({ error: "The key token is for another app" });
  const memberOf = await registryPerson(req, res, ledger, tenant);
  if (!memberOf) return;
  let snapshot;
  try { snapshot = await registrySnapshot(ledger, tenant); } catch (e) { return res.status(e.notFound ? 404 : 503).json({ error: "Registry unavailable" }); }
  const member = memberOf(commitment);
  const registered = (snapshot.leaves || []).includes(commitment) || (snapshot.suspended || []).includes(commitment);
  if (registered && !(snapshot.members || []).includes(member)) return res.status(404).json({ error: "That registration isn't yours", code: "not_owner" });
  const existing = deviceBindings.get(ledger, tenant, token.key_id);
  if (!deviceBindings.bind(ledger, tenant, token.key_id, commitment, member, { published: DB_.published(existing, snapshot) })) {
    return res.status(409).json({ error: "This key is bound to another registration", code: "already_bound" });
  }
  return res.json({ bound: registered, pending: !registered });
});

// POST /membership/key-status {statement, sig} (op "status"): the relay asks
// whether a key is bound and its leaf suspended. Answers the key's state only.
app.post("/membership/key-status", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const s = relayStatementOr(res, req.body, "status");
  if (!s) return;
  const binding = deviceBindings.get(s.ledger, s.tenant, s.key_id);
  if (!binding || !knownRegistry(s.ledger, s.tenant)) return res.json(DB_.keyStatus(null));
  try { return res.json(DB_.keyStatus(binding, await registrySnapshot(s.ledger, s.tenant))); }
  catch (e) { return res.status(503).json({ error: "Registry unavailable" }); }
});

// POST /membership/device-suspend {statement, sig} (op "suspend", reason
// tripwire | fraud_metric | devicecheck): the relay's device memory tripped
// on a key; the gate signs tx 17 for the leaf it is bound to, and the relay
// broadcasts it. A key without a published binding: 404 {bound: false} (the
// relay refuses it and keeps the trip until the binding counts).
app.post("/membership/device-suspend", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const s = relayStatementOr(res, req.body, "suspend");
  if (!s) return;
  const binding = deviceBindings.get(s.ledger, s.tenant, s.key_id);
  if (!binding || !knownRegistry(s.ledger, s.tenant)) return res.status(404).json({ bound: false });
  const M = require("./membershipPublication.cjs");
  try {
    const snapshot = await registrySnapshot(s.ledger, s.tenant);
    // Not published yet: the relay refuses the key anyway and keeps the trip
    // until the binding counts, then moves it on chain.
    if (!DB_.published(binding, snapshot)) return res.status(404).json({ bound: false });
    return res.json({ bound: true, tx: M.signMembershipSuspension(M.buildDeviceSuspension({ snapshot, commitment: binding.commitment, reason: s.reason }), PRIVATE_KEY_OBJ) });
  } catch (error) {
    if (error.message === "Already suspended") return res.json({ bound: true, suspended: true });
    if (error.message === "Not registered") return res.status(404).json({ bound: true, error: "The bound registration is gone" });
    return res.status(503).json({ error: "Registry unavailable" });
  }
});

// POST /attest is installed by voteShareGrants.cjs (installVoteShareRoutes):
// the device proves its enrolled secret; no Didit session id is accepted.

// -- Didit webhook audit log ---------------------------------------------
//
// Unlike /attest, this endpoint's correctness does NOT self-verify against
// an independent third party (there's no live Didit check to make here --
// the caller is just handing over a record populist.js already validated
// via its own Didit HMAC check). So unlike /attest, which any caller can
// hit because a forged request simply can't produce a valid Didit
// "Approved" decision, this endpoint needs its own auth: a shared secret
// known only to populist.js and this instance, checked via constant-time
// comparison. This does not weaken the actual tamper-evidence guarantee of
// the audit log itself (that comes from the OCI retention rule on the
// bucket, plus this instance's own instance-principal identity only being
// granted "use objects", never "manage objects" i.e. no delete) -- it only
// gates who can add new entries, the same as any authenticated write API.
function timingSafeEqual(a, b) {
  const bufA = Buffer.from(a || "", "utf8");
  const bufB = Buffer.from(b || "", "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

app.post("/audit-log", async (req, res) => {
  try {
    const authHeader = req.get("authorization") || "";
    const presented = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    if (!timingSafeEqual(presented, AUDIT_LOG_SHARED_SECRET)) {
      return res.status(401).json({ error: "unauthorized" });
    }

    const { eventId, record } = req.body || {};
    if (!eventId || !record) {
      return res.status(400).json({ error: "eventId and record are required" });
    }

    const { written } = await auditChain.append(`didit-webhook/${eventId}.json`, JSON.stringify(record));
    // The sender retries on an error; a failed write is a gap in the chain, then the retry.
    if (!written) return res.status(500).json({ error: "internal error" });

    res.json({ success: true });
  } catch (err) {
    console.error("audit-log error:", err.message);
    res.status(500).json({ error: "internal error" });
  }
});

const PORT = process.env.PORT || 8443;
const TLS_KEY = process.env.TLS_KEY_PATH;
const TLS_CERT = process.env.TLS_CERT_PATH;
// More certificates, chosen by the hostname the client asks for (SNI): the
// service is reached under more than one domain (attest.thumbprint.us, and
// attest.youinpolitics.com while older app builds use it), each Cloudflare
// zone with its own origin certificate. Format:
//   TLS_SNI_CERTS="thumbprint.us,*.thumbprint.us=/path/key.pem:/path/cert.pem;other=..."
// Hostnames no entry names get TLS_KEY_PATH/TLS_CERT_PATH.
function sniContexts(spec) {
  return String(spec || "").split(";").map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    const [hosts, paths] = entry.split("=");
    const [key, cert] = String(paths || "").split(":");
    if (!hosts || !key || !cert) throw new Error(`TLS_SNI_CERTS entry "${entry}" is not hosts=key:cert`);
    return { hosts: hosts.split(",").map((h) => h.trim()).filter(Boolean), key, cert };
  });
}

// Oblivious HTTP (ohttp.cjs): sealed requests arrive at POST /ohttp and are
// served by this same app on a listener only this machine can reach.
const OHTTP_INNER_PORT = Number(process.env.OHTTP_INNER_PORT || 8444);

async function start() {
  diditApiKey = await fetchDiditApiKey();
  const { createDiditKeys, parseTenantSecrets } = require("./diditKeys.cjs");
  const tenantKeys = {};
  for (const [tenant, secretId] of Object.entries(parseTenantSecrets(process.env.DIDIT_TENANT_SECRETS))) tenantKeys[tenant] = await fetchDiditApiKey(secretId);
  diditKeys = createDiditKeys({ defaultKey: diditApiKey, tenantKeys });
  for (const [tenant, c] of Object.entries(IDENTUS_TENANTS)) {
    if (!TENANT_ID.test(tenant) || !c?.agent_url || !c.api_key_secret) { console.error(`IDENTUS_TENANTS: ${tenant} needs agent_url and api_key_secret; skipped`); continue; }
    identusAgents.set(tenant, { agentUrl: c.agent_url, publicUrl: c.public_url || c.agent_url, schemaId: c.schema_id, apiKey: await cloud.secrets.get(c.api_key_secret) });
  }
  if (identusAgents.size) console.log(`Identus agents configured (keys never logged): ${[...identusAgents.keys()].join(", ")}`);
  console.log(`Didit API keys loaded from the secret store (never logged): default + ${diditKeys.tenants().length} consumer(s): ${diditKeys.tenants().join(", ") || "none"}`);

  const ohttp = require("./ohttp.cjs");
  const ohttpKeys = await ohttp.deriveGatewayKeys(ROOT_SEED);
  ohttp.installOhttpGateway(app, { keys: ohttpKeys, innerPort: OHTTP_INNER_PORT, express });
  require("http").createServer(app).listen(OHTTP_INNER_PORT, "127.0.0.1");
  for (const key of ohttpKeys) console.log(`Oblivious HTTP key config ${key.suite.name} ${key.config.toString("hex")}`);
  console.log(`Oblivious HTTP inner listener 127.0.0.1:${OHTTP_INNER_PORT}`);

  // Erase which device key each person was signed for when a poll is deleted
  // (never at close: closing only pauses, and eligibility removal needs them).
  require("./pollRetention.cjs").startPollRetention({ db, relayBaseURL: RELAY_BASE_URL,
    // "<tenant>/voting/<poll>": the poll on whichever configured ledger has it.
    async lookupTenantPoll(scope) {
      const [tenant, core, id, extra] = scope.split("/");
      if (core !== "voting" || extra !== undefined || !TENANT_ID.test(tenant || "") || !id) return null;
      for (const rpc of Object.values(TWO_LIST_LEDGERS)) {
        try { return await ledgerQuery(rpc, `/${tenant}/voting/poll/${id}`); } catch (e) { if (!e.notFound) throw e; }
      }
      return null;
    } });

  if (TLS_KEY && TLS_CERT && fs.existsSync(TLS_KEY) && fs.existsSync(TLS_CERT)) {
    const https = require("https");
    const server = https.createServer({ key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) }, app);
    for (const context of sniContexts(process.env.TLS_SNI_CERTS)) {
      const credentials = { key: fs.readFileSync(context.key), cert: fs.readFileSync(context.cert) };
      for (const host of context.hosts) server.addContext(host, credentials);
      console.log(`TLS certificate for ${context.hosts.join(", ")} (by SNI)`);
    }
    server.listen(PORT, () => console.log(`populist-idv-enclave listening on https://0.0.0.0:${PORT}`));
  } else {
    app.listen(PORT, () => console.log(`populist-idv-enclave listening on http://0.0.0.0:${PORT} (NO TLS -- set TLS_KEY_PATH/TLS_CERT_PATH)`));
  }
}

start().catch((err) => {
  console.error("Failed to start:", err);
  process.exit(1);
});
