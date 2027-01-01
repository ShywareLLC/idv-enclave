// Device secrets: ballots and vote-share grants without trusting a Didit
// session id (session ids are on the public ledger and in Populist's DB).
//
// 1. Device secret (POST /device-secret/enroll). Right after the person's
//    Didit verification (the face scan) is Approved, the device presents that
//    session once with the enrollment secret it committed to before the
//    scan; the enclave re-checks it with Didit, checks the commitment,
//    consumes the session for good, and returns a fresh 32-byte secret it
//    also keeps. From then on a session
//    id is useless here -- whoever learns one later (Populist's server, a log
//    reader, anyone reading the chain) can't enroll again with it.
//    It also returns an identity key: the verified document reference is
//    stored here only encrypted under that key, which the enclave does not
//    keep, so this database alone reveals no document numbers.
// 1b. Ballot keys (POST /attest). The device proves it holds the secret and
//    presents the identity key; the enclave decrypts the document reference
//    in memory, computes the poll's identity_hash (identityHash.cjs) and signs
//    the same statement the chain verifies.
// 1c. Browsers (POST /device-secret/delegate). A phone approving a browser
//    vouches for it with a second credential under the same verification
//    that ends with the approval; the browser never scans.
// 2. Key statement (POST /vote-share/attest-key). The device proves it holds
//    the secret with an HMAC over (account, device, its signing key, time);
//    the enclave vouches that the signing key is the account's.
// 3. The device signs each grant with that key; the reconciling authority
//    checks both signatures on storing it and on every access.
//
// Only the granter is verified; the grantee is only named, and the enclave is
// never in the access path.

const crypto = require("node:crypto");
const { identityHashOf } = require("./identityHash.cjs");
const pq = require("./pqKey.cjs");

// Firebase UIDs, including Apple sign-in ones ("apple:001234.abc….0456").
const UID = /^[A-Za-z0-9:._-]{1,128}$/;
// Device and ballot signing keys are ML-DSA-65 (pqKey.cjs); an identity_key
// is a 32-byte sealing secret the device holds.
const PUB_HEX = pq.PUB_HEX;
const KEY_HEX = /^[0-9a-f]{64}$/;
const MAC_HEX = /^[0-9a-f]{64}$/;
const DEVICE_ID = /^[0-9a-f-]{36}$/;
const MAX_SKEW_MS = 5 * 60 * 1000;
/// The phone's enrollment commitment, carried by Didit in vendor_data:
/// sha256 of a secret the phone generated before verification started. Only
/// the phone has the secret; Populist (which created the session) saw only
/// the hash. Enrollment requires the secret, so no one else can enroll with
/// this session -- whenever and however they learn its id.
function commitmentOf(decision) {
  try {
    const value = JSON.parse(decision?.vendor_data || "{}").device_commitment;
    return typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? value : null;
  } catch {
    return null;
  }
}

/// Whether `secretHex` is the preimage of this verification's commitment.
function matchesCommitment(decision, secretHex) {
  const commitment = commitmentOf(decision);
  if (!commitment || typeof secretHex !== "string" || !/^[0-9a-f]{64}$/.test(secretHex)) return false;
  return sameHex(crypto.createHash("sha256").update(Buffer.from(secretHex, "hex")).digest("hex"), commitment);
}

/// The bytes the enclave signs: newline-joined fields (identical in every language).
function keyAttestationMessage(userId, pubKeyHex) {
  return ["shyware-vote-share-key-v1", userId, pubKeyHex].join("\n");
}

/// The bytes the device MACs with its secret to ask for a key statement.
function keyRequestMessage(userId, deviceId, pubKeyHex, timestamp) {
  return ["shyware-vote-share-key-request-v1", userId, deviceId, pubKeyHex, timestamp].join("\n");
}

function verifySignature(publicKeyHex, message, signatureHex) {
  try {
    return pq.verify(pq.publicKeyFromHex(publicKeyHex), Buffer.from(message, "utf8"), signatureHex, "hex");
  } catch {
    return false;
  }
}

function hmacHex(secretHex, message) {
  return crypto.createHmac("sha256", Buffer.from(secretHex, "hex")).update(message, "utf8").digest("hex");
}

function sameHex(a, b) {
  const left = Buffer.from(a, "hex"), right = Buffer.from(b, "hex");
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
}

function createDeviceSecretTables(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS device_secrets (
      device_id TEXT PRIMARY KEY,
      firebase_uid TEXT NOT NULL,
      secret_hex TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `);
  // Shared with voteRecovery.cjs (same definition there).
  db.exec("CREATE TABLE IF NOT EXISTS authorized_vote_devices(poll_id TEXT NOT NULL,identity_hash TEXT NOT NULL,voter_pub_key TEXT NOT NULL,PRIMARY KEY(poll_id,identity_hash,voter_pub_key))");
  const columns = db.prepare("PRAGMA table_info(device_secrets)").all().map((c) => c.name);
  if (!columns.includes("document_ct")) db.exec("ALTER TABLE device_secrets ADD COLUMN document_ct TEXT NULL");
  // A browser a phone approved (POST /device-secret/delegate): its credential
  // ends with the approval, and it names the device that vouched for it.
  if (!columns.includes("expires_at")) db.exec("ALTER TABLE device_secrets ADD COLUMN expires_at TEXT NULL");
  if (!columns.includes("delegated_from")) db.exec("ALTER TABLE device_secrets ADD COLUMN delegated_from TEXT NULL");
  // Every session ever presented for enrollment, kept forever: one use only.
  db.exec(`
    CREATE TABLE IF NOT EXISTS consumed_device_secret_sessions (
      session_hash TEXT PRIMARY KEY,
      firebase_uid TEXT NOT NULL,
      consumed_at TEXT NOT NULL
    )
  `);
}

/// Installs /device-secret/enroll and /vote-share/attest-key.
/// `checkDiditSession` and `firebaseUidOf` are the enclave's Didit helpers.
/// AES-256-GCM: iv || tag || ciphertext, hex.
function sealDocument(keyHex, documentKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(keyHex, "hex"), iv);
  const body = Buffer.concat([cipher.update(documentKey, "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("hex");
}

function openDocument(keyHex, sealedHex) {
  const sealed = Buffer.from(sealedHex, "hex");
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(keyHex, "hex"), sealed.subarray(0, 12));
  decipher.setAuthTag(sealed.subarray(12, 28));
  return Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]).toString("utf8");
}

/// Verifies the device's HMAC over `fields` with its enrolled secret; returns
/// its row or null. A delegated credential past its end counts as no device.
function provenDevice(db, userId, deviceId, fields, mac, nowMs = Date.now()) {
  const device = db.prepare("SELECT secret_hex, document_ct, expires_at, delegated_from FROM device_secrets WHERE device_id = ? AND firebase_uid = ?").get(deviceId, userId);
  if (!device || !sameHex(hmacHex(device.secret_hex, fields.join("\n")), mac)) return null;
  if (device.expires_at && !(Date.parse(device.expires_at) > nowMs)) return null;
  return device;
}

/// What an enrolled phone MACs to vouch for a browser it approved, until `expiresAt`.
function delegateRequestMessage(userId, deviceId, expiresAt, timestamp) {
  return ["shyware-device-delegate-request-v1", userId, deviceId, expiresAt, timestamp].join("\n");
}

/// The longest a phone may vouch for a browser: the relay's approval (an hour) and a little slack.
const MAX_DELEGATION_MS = 65 * 60 * 1000;

/// The ballot request the device MACs (no session id anywhere), over its
/// ML-DSA-65 ballot key, so the key can't be swapped on the way in.
function ballotKeyRequestMessage(userId, deviceId, voterPubKeyHex, pollId, timestamp) {
  return ["shyware-ballot-key-request-v1", userId, deviceId, voterPubKeyHex, pollId, timestamp].join("\n");
}

// checkScope(scope, body): null when the scope may be attested, else an
// error message. A voting poll id has no "/"; "tenant/core/id" scopes on a
// shyware ledger are only for tenants whose identity provider is Didit.
// checkAccount(userId, body): null, or why the account isn't proven. A
// tenant whose manifest names a sign-in (auth.oidc) has the account's ID
// token verified here, instead of trusting the account id its server put in
// Didit's vendor_data.
function installVoteShareRoutes(app, { db, privateKey, checkDiditSession, firebaseUidOf, documentKeyOf, checkScope = async (scope) => (scope.includes("/") ? "Ledger scopes are not configured" : null), checkAccount = async () => null, log = async () => {}, logAttest = async () => {}, now = () => Date.now() }) {
  createDeviceSecretTables(db);
  // Sessions are kept as hashes: the table itself never holds a usable id.
  const sessionHash = (id) => crypto.createHash("sha256").update(id, "utf8").digest("hex");

  app.post("/device-secret/enroll", async (req, res) => {
    res.set("Cache-Control", "no-store");
    const { session_id, user_id, enrollment_secret } = req.body || {};
    // Name each problem (never the values), so a client can tell an old SDK
    // that sends no secret from a malformed field.
    const problems = [
      ...(typeof session_id !== "string" || !session_id ? ["session_id missing"] : []),
      ...(typeof user_id !== "string" ? ["user_id missing"] : !UID.test(user_id) ? ["user_id malformed"] : []),
      ...(enrollment_secret == null ? ["enrollment_secret missing (an app built before the pre-scan secret)"]
        : typeof enrollment_secret !== "string" || !/^[0-9a-f]{64}$/.test(enrollment_secret) ? ["enrollment_secret malformed (64 lowercase hex expected)"] : [])
    ];
    if (problems.length) {
      return res.status(400).json({ error: `Enrollment request rejected: ${problems.join("; ")}`, problems });
    }
    let accountProblem;
    try { accountProblem = await checkAccount(user_id, req.body); } catch { return res.status(503).json({ error: "Sign-in verification unavailable" }); }
    if (accountProblem) {
      await log({ timestamp: new Date(now()).toISOString(), user_id, outcome: "account_unproven" });
      return res.status(403).json({ error: accountProblem, code: "account_unproven" });
    }
    const hash = sessionHash(session_id);
    if (db.prepare("SELECT 1 FROM consumed_device_secret_sessions WHERE session_hash = ?").get(hash)) {
      await log({ timestamp: new Date(now()).toISOString(), user_id, outcome: "session_already_used" });
      return res.status(409).json({ error: "This verification was already used to enroll a device", code: "session_used" });
    }
    let decision;
    try {
      decision = await checkDiditSession(session_id, user_id);
    } catch {
      return res.status(503).json({ error: "Identity verification unavailable" });
    }
    let boundUid = null;
    try { boundUid = firebaseUidOf(decision); } catch { boundUid = null; }
    if (decision?.status !== "Approved" || boundUid !== user_id) {
      await log({ timestamp: new Date(now()).toISOString(), user_id, outcome: "verification_failed" });
      return res.status(403).json({ error: "Identity verification failed" });
    }
    if (!matchesCommitment(decision, enrollment_secret)) {
      await log({ timestamp: new Date(now()).toISOString(), user_id, outcome: "commitment_mismatch" });
      return res.status(403).json({ error: "This verification wasn't started on this device", code: "commitment_mismatch" });
    }
    let documentKey;
    try { documentKey = documentKeyOf(decision); } catch { documentKey = null; }
    if (!documentKey) return res.status(403).json({ error: "The verification has no identity document" });
    const deviceId = crypto.randomUUID();
    const secretHex = crypto.randomBytes(32).toString("hex");
    const identityKeyHex = crypto.randomBytes(32).toString("hex");   // not kept here
    const documentCt = sealDocument(identityKeyHex, documentKey);
    const at = new Date(now()).toISOString();
    try {
      db.transaction(() => {
        db.prepare("INSERT INTO consumed_device_secret_sessions (session_hash, firebase_uid, consumed_at) VALUES (?, ?, ?)").run(hash, user_id, at);
        db.prepare("INSERT INTO device_secrets (device_id, firebase_uid, secret_hex, created_at, document_ct) VALUES (?, ?, ?, ?, ?)").run(deviceId, user_id, secretHex, at, documentCt);
      })();
    } catch {
      // A concurrent enrollment with the same session won the race.
      return res.status(409).json({ error: "This verification was already used to enroll a device", code: "session_used" });
    }
    await log({ timestamp: at, user_id, device_id: deviceId, outcome: "enrolled" });
    return res.json({ device_id: deviceId, secret_hex: secretHex, identity_key_hex: identityKeyHex });
  });

  // POST /device-secret/delegate -- a browser borrows the phone's verification.
  // The phone that approves a browser (relay web_session.go) proves it holds
  // its secret and presents its identity key; the enclave enrolls a second
  // credential under the same verified document, sealed under a fresh
  // identity key, that ends at expires_at. The phone seals it to a key only
  // that browser holds, so the browser attests its own ballot keys (it holds
  // their private keys; the enclave and the phone never do) without a scan of
  // its own. It grants nothing the phone couldn't already do, for an hour at
  // most; a delegated credential can't delegate again or vouch for vote-share
  // keys.
  app.post("/device-secret/delegate", async (req, res) => {
    res.set("Cache-Control", "no-store");
    const { user_id, device_id, identity_key, expires_at, timestamp, mac } = req.body || {};
    if (typeof user_id !== "string" || !UID.test(user_id) || typeof device_id !== "string" || !DEVICE_ID.test(device_id)
        || typeof identity_key !== "string" || !KEY_HEX.test(identity_key) || typeof mac !== "string" || !MAC_HEX.test(mac)
        || typeof expires_at !== "string" || typeof timestamp !== "string") {
      return res.status(400).json({ error: "user_id, device_id, identity_key, expires_at, timestamp and mac are required" });
    }
    const nowMs = now();
    const at = Date.parse(timestamp);
    if (!Number.isFinite(at) || Math.abs(nowMs - at) > MAX_SKEW_MS) return res.status(400).json({ error: "The request is stale; sign it again" });
    const ends = Date.parse(expires_at);
    if (!Number.isFinite(ends) || ends <= nowMs || ends - nowMs > MAX_DELEGATION_MS) {
      return res.status(400).json({ error: "expires_at must be within the next hour" });
    }
    const device = provenDevice(db, user_id, device_id, delegateRequestMessage(user_id, device_id, expires_at, timestamp).split("\n"), mac, nowMs);
    if (!device || !device.document_ct || device.delegated_from) {
      await log({ timestamp: new Date(nowMs).toISOString(), user_id, device_id, outcome: "delegate_refused" });
      return res.status(403).json({ error: "This device isn't enrolled for this account", code: "device_not_enrolled" });
    }
    let documentKey;
    try { documentKey = openDocument(identity_key, device.document_ct); } catch {
      return res.status(403).json({ error: "Identity key doesn't match this device", code: "device_not_enrolled" });
    }
    const delegateId = crypto.randomUUID();
    const secretHex = crypto.randomBytes(32).toString("hex");
    const identityKeyHex = crypto.randomBytes(32).toString("hex");   // not kept here
    const expiresAt = new Date(ends).toISOString();
    const createdAt = new Date(nowMs).toISOString();
    db.transaction(() => {
      // Ended delegations are useless (provenDevice); drop them as we go.
      db.prepare("DELETE FROM device_secrets WHERE expires_at IS NOT NULL AND expires_at < ?").run(createdAt);
      db.prepare("INSERT INTO device_secrets (device_id, firebase_uid, secret_hex, created_at, document_ct, expires_at, delegated_from) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .run(delegateId, user_id, secretHex, createdAt, sealDocument(identityKeyHex, documentKey), expiresAt, device_id);
    })();
    await log({ timestamp: createdAt, user_id, device_id, outcome: "delegated" });
    return res.json({ device_id: delegateId, secret_hex: secretHex, identity_key_hex: identityKeyHex, expires_at: expiresAt });
  });

  app.post("/vote-share/attest-key", async (req, res) => {
    res.set("Cache-Control", "no-store");
    const { user_id, device_id, pub_key, timestamp, mac } = req.body || {};
    if (typeof user_id !== "string" || !UID.test(user_id) || typeof device_id !== "string" || !DEVICE_ID.test(device_id)
        || typeof pub_key !== "string" || !PUB_HEX.test(pub_key) || typeof mac !== "string" || !MAC_HEX.test(mac)
        || typeof timestamp !== "string") {
      return res.status(400).json({ error: "user_id, device_id, pub_key, timestamp and mac are required" });
    }
    const at = Date.parse(timestamp);
    if (!Number.isFinite(at) || Math.abs(now() - at) > MAX_SKEW_MS) {
      return res.status(400).json({ error: "The request is stale; sign it again" });
    }
    const proven = provenDevice(db, user_id, device_id, keyRequestMessage(user_id, device_id, pub_key, timestamp).split("\n"), mac);
    // Enrollments from before freshness and document sealing don't count.
    // Nor does a browser's borrowed credential: grants are the phone's to sign.
    const device = proven?.document_ct && !proven.delegated_from ? proven : null;
    if (!device) {
      await log({ timestamp: new Date(now()).toISOString(), user_id, device_id, outcome: "device_proof_failed" });
      return res.status(403).json({ error: "This device isn't enrolled for this account", code: "device_not_enrolled" });
    }
    const signature = crypto.sign(null, Buffer.from(keyAttestationMessage(user_id, pub_key), "utf8"), privateKey).toString("hex");
    await log({ timestamp: new Date(now()).toISOString(), user_id, device_id, pub_key, outcome: "signed" });
    return res.json({ user_id, pub_key, key_attestation_sig: signature });
  });

  // POST /attest -- ballot key statement, proven by the device, not a session.
  // Signs exactly what the chain verifies: sha256(voter_pub_key || poll_id || identity_hash).
  app.post("/attest", async (req, res) => {
    res.set("Cache-Control", "no-store");
    const timestamp = new Date(now()).toISOString();
    const { user_id, device_id, voter_pub_key, poll_id, timestamp: requestedAt, mac, identity_key, stream_nonce } = req.body || {};
    // A cam scope (a channel) enrolls one stream: stream_nonce (the stream's
    // submission id, sha256(beacon || submission nonce)) goes into the identity
    // hash, so one creator's streams are not linkable to each other on the
    // ledger, and a fresh scan recomputes it from the public id.
    const cam = typeof poll_id === "string" && poll_id.split("/")[1] === "cam";
    if (cam ? !/^[0-9a-f]{64}$/.test(stream_nonce || "") : stream_nonce !== undefined) {
      return res.status(400).json({ error: cam ? "A channel enrolls one stream: stream_nonce (32-byte hex) is required" : "stream_nonce is only for cam" });
    }
    if (typeof user_id !== "string" || !UID.test(user_id) || typeof device_id !== "string" || !DEVICE_ID.test(device_id)
        || typeof voter_pub_key !== "string" || !PUB_HEX.test(voter_pub_key) || typeof poll_id !== "string" || !poll_id || poll_id.length > 128
        || typeof mac !== "string" || !MAC_HEX.test(mac) || typeof identity_key !== "string" || !KEY_HEX.test(identity_key)
        || typeof requestedAt !== "string") {
      await logAttest({ timestamp, outcome: "bad_request", httpStatus: 400 });
      return res.status(400).json({ error: "user_id, device_id, voter_pub_key, poll_id, timestamp, mac and identity_key are required" });
    }
    const at = Date.parse(requestedAt);
    if (!Number.isFinite(at) || Math.abs(now() - at) > MAX_SKEW_MS) return res.status(400).json({ error: "The request is stale; sign it again" });
    let refused;
    try { refused = await checkScope(poll_id, req.body); } catch { return res.status(503).json({ error: "Ledger unavailable" }); }
    if (refused) {
      await logAttest({ timestamp, outcome: "scope_refused", httpStatus: 403 });
      return res.status(403).json({ error: refused, code: "scope_refused" });
    }
    const device = provenDevice(db, user_id, device_id, ballotKeyRequestMessage(user_id, device_id, voter_pub_key, poll_id, requestedAt).split("\n"), mac, now());
    if (!device) {
      await logAttest({ timestamp, poll_id, outcome: "device_proof_failed", httpStatus: 403 });
      return res.status(403).json({ error: "This device isn't enrolled for this account", code: "device_not_enrolled" });
    }
    if (!device.document_ct) return res.status(403).json({ error: "This device must enroll again", code: "device_not_enrolled" });
    let documentKey;
    try { documentKey = openDocument(identity_key, device.document_ct); } catch {
      await logAttest({ timestamp, poll_id, outcome: "identity_key_failed", httpStatus: 403 });
      return res.status(403).json({ error: "Identity key doesn't match this device", code: "device_not_enrolled" });
    }
    const identityHash = identityHashOf(documentKey, cam ? `${poll_id}\n${stream_nonce}` : poll_id);
    db.prepare("INSERT OR IGNORE INTO authorized_vote_devices(poll_id,identity_hash,voter_pub_key) VALUES (?,?,?)").run(poll_id, identityHash, voter_pub_key);
    // A stream's enrollment names its entry (stream_nonce is the stream's own
    // submission id), so the gate can check it and a fresh scan recomputes it.
    const digest = crypto.createHash("sha256").update(Buffer.from(`${voter_pub_key}${poll_id}${identityHash}${cam ? `:entry:${stream_nonce}` : ""}`, "utf8")).digest();
    const signature = crypto.sign(null, digest, privateKey);
    // The audit record says a ballot key was signed for this poll, not whose
    // or which: identity_hash next to voter_pub_key would let anyone reading
    // the bucket match a person to their ballot's public ownership hash.
    await logAttest({ timestamp, poll_id, outcome: "signed", httpStatus: 200 });
    const { accountBinding, diditUid } = require("./accountBinding.cjs");
    return res.json({ idv_attestation_sig: signature.toString("hex"), identity_hash: identityHash, voter_pub_key, poll_id,
      ...accountBinding(poll_id, identityHash, diditUid(user_id), privateKey) });
  });
}

module.exports = { matchesCommitment, keyAttestationMessage, keyRequestMessage, ballotKeyRequestMessage, delegateRequestMessage, MAX_DELEGATION_MS, verifySignature, hmacHex, sealDocument, openDocument, provenDevice, UID, DEVICE_ID, MAC_HEX, PUB_HEX, KEY_HEX, MAX_SKEW_MS, installVoteShareRoutes };
