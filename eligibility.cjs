// The delete-only eligibility authority, on the enclave's side (core
// protocol/eligibility; patent Claims 10-14).
//
// The operator delegates the authority one Ed25519 key (Thumbprint:
// ELIGIBILITY_AUTHORITY_PUBKEY_HEX, the same key as the validator's
// --eligibility-authority-pubkey). The authority signs a request naming a
// participant only through a hiding commitment; this enclave opens it,
// derives the participant's identity_hash (its own key; no one else can) and
// co-signs. Neither signature alone is an action the chain accepts.
//
// It can only take away. A rescinded participant and their ballot leave the
// next release together, as with a withdrawal; a restricted participant's
// submissions are refused. The chain's records are the only state: the gate
// reads them from the ledger at each release, so nothing here can drift from
// what was accepted.
const crypto = require("node:crypto");

const ADVERSE = new Set(["disable", "freeze", "rescind"]);
const KNOWN = new Set([...ADVERSE, "restore"]);
const MAX_REASON_BYTES = 280;
const hex32 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const sha = (...parts) => { const h = crypto.createHash("sha256"); for (const p of parts) h.update(p); return h.digest(); };

function actionId(nonceHex) {
  if (!hex32(nonceHex)) throw new Error("action nonce must be 32 bytes of lowercase hex");
  return sha(Buffer.from("shyware-authority-action-id:v1\0"), Buffer.from(nonceHex, "hex")).toString("hex");
}

// naming: "document:<type>:<country>:<number>" or "didit-session:<id>".
function targetCommitment(naming, salt) {
  return sha(Buffer.from("shyware-eligibility-target:v1\0"), Buffer.from(naming, "utf8"), Buffer.from([0]), salt).toString("hex");
}

function requestMessage(scope, nonceHex, actionType, reason, commitment, referenced = "") {
  const reasonHash = sha(Buffer.from(reason, "utf8")).toString("hex");
  const h = crypto.createHash("sha256");
  for (const part of ["shyware-authority-request:v1", scope, nonceHex, actionType, reasonHash, commitment, referenced]) h.update(part, "utf8").update(Buffer.from([0]));
  return h.digest();
}

function cosignMessage(request, identityHash) {
  return sha(Buffer.from("shyware-authority-cosign:v1\0"), Buffer.from(request.toString("hex")), Buffer.from([0]), Buffer.from(identityHash));
}

const flushMessage = (scope, issuedAt) => Buffer.from(`shyware-eligibility-flush:v1:${scope}:${issuedAt}`);

// Each participant's active adverse action, as the chain computes it.
function activeActions(actions) {
  const active = new Map();
  for (const a of actions || []) {
    if (ADVERSE.has(a.action_type)) active.set(a.identity_hash, a);
    else if (active.get(a.identity_hash)?.action_id === a.referenced_action_id) active.delete(a.identity_hash);
  }
  return active;
}

const ed25519Key = (hex) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });

// Checks a request's shape and the authority's signature; returns the action id.
function verifyRequest(body, scope, authorityKey) {
  const { action_type, action_nonce, reason, target_commitment, referenced_action_id = "", authority_sig } = body || {};
  if (!KNOWN.has(action_type)) throw new Error("Unknown action type");
  if (typeof reason !== "string" || !reason || Buffer.byteLength(reason, "utf8") > MAX_REASON_BYTES) throw new Error("Invalid reason");
  if (!hex32(target_commitment)) throw new Error("Invalid target commitment");
  if ((action_type === "restore") !== (referenced_action_id !== "")) throw new Error("A restore, and only a restore, references an action");
  const id = actionId(action_nonce);
  const request = requestMessage(scope, action_nonce, action_type, reason, target_commitment, referenced_action_id);
  if (!authorityKey || !crypto.verify(null, request, authorityKey, Buffer.from(String(authority_sig || ""), "base64"))) throw new Error("Invalid eligibility authority signature");
  return { id, request };
}

// The tx-15 envelope the chain takes. Go's []byte fields are base64 in JSON.
function buildActionTx(body, identityHash, request, privateKey, signPqFn) {
  const cosign = cosignMessage(request, identityHash);
  const pq = signPqFn ? signPqFn(cosign) : undefined;
  const data = {
    scoping_id: body.poll_id, action_nonce: body.action_nonce, action_type: body.action_type, reason: body.reason,
    target_commitment: body.target_commitment, ...(body.referenced_action_id ? { referenced_action_id: body.referenced_action_id } : {}),
    identity_hash: identityHash, enclave_sig: crypto.sign(null, cosign, privateKey).toString("base64"), ...(pq ? { enclave_sig_pq: pq } : {}),
  };
  return { type: 15, signature: body.authority_sig, data };
}

// Drops each rescinded participant still listed, with their ballot. owners:
// identity_hash -> Set of that participant's ballot-ownership hashes (from the
// enclave's own device records). Returns how many pairs it removed.
function applyRescissions(ballots, participants, active, owners) {
  let removed = 0;
  for (const [identityHash, action] of active) {
    if (action.action_type !== "rescind" || !participants.has(identityHash)) continue;
    const mine = owners(identityHash);
    const ballot = [...ballots.values()].find((b) => mine.has(b.voter_pub_key_hash));
    if (!ballot) throw new Error("Rescinded participant's ballot not found");
    ballots.delete(ballot.ballot_id);
    participants.delete(identityHash);
    removed++;
  }
  return removed;
}

// Ballot-ownership hashes for a participant, as the gate assigns them.
function ownerHashes(pollId, deviceKeys, recoveredOwners) {
  const set = new Set(recoveredOwners);
  for (const key of deviceKeys) set.add(crypto.createHash("sha256").update("partition-migration-auth:" + key + ":" + pollId).digest("hex"));
  return set;
}

module.exports = { ADVERSE, actionId, targetCommitment, requestMessage, cosignMessage, flushMessage, activeActions, ed25519Key, verifyRequest, buildActionTx, applyRescissions, ownerHashes };
