// The admission gate for two-list cores (shystore, shychat, shycam): the
// generic form of buildSeparatedRelease (separatedPublication.cjs), which stays
// voting's own and unchanged. Core counterpart: ShywareLLC/core
// protocol/submission/release.go.
//
// Each submission comes from a participant's device with its enrollment (this
// enclave's idv_attestation_sig over sha256(device_pub || scope ||
// identity_hash), from Didit or wallet enrollment). The gate verifies it
// privately and answers with the scope's complete two lists, sorted
// independently and signed, so the ledger never sees a device key, a nonce
// or an identity next to a submission.
//
// scope (enrollment and device signatures) = "<tenant>/<core>/<scoping_id>",
// so an enrollment for one tenant's bucket is worthless for another's.
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');

// cam: a creator channel's stream registrations (core domain/state/shycam).
// They only add (op submit), and the registered stream key is the enrolled
// device key, so the stream's records are signed by the key the gate admitted.
const DOMAINS = {
  store: { domain: 'shystore', txType: 8 },
  // entry: enrollments may name the submission id (per-message identity);
  // 'required' when every enrollment does (cam: one per stream).
  chat: { domain: 'shychat', txType: 7, entry: 'optional' },
  cam: {
    domain: 'shycam', txType: 2, ops: ['submit'], entry: 'required',
    checkPayload(payload, devicePubKey) {
      const keys = Object.keys(payload).sort().join(',');
      if (keys !== 'kind,stream_key' || !['live', 'upload'].includes(payload.kind)
        || payload.stream_key !== sha256(Buffer.from(devicePubKey, 'hex'))) fail('Invalid payload');
    },
  },
};
const MAX_PAYLOAD_BYTES = 64 * 1024;
// One release carries at most this many changes, each proven to the chain by
// its device's own signature (core protocol/submission/proofs.go MaxReleaseChanges).
const MAX_CHANGES = 32;
const hex32 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const deviceKey = value => typeof value === 'string' && pq.PUB_HEX.test(value);
const fail = message => { throw new Error(message); };

// What the device signs: op, nonce, scope and the payload's hash ("" for a withdrawal).
function deviceMessage(op, nonce, scope, payloadJSON) {
  return `${op}:${nonce}:${scope}:${payloadJSON == null ? '' : sha256(payloadJSON)}`;
}

function ownerHash(devicePubKey, scope) {
  return sha256('two-list-owner:' + devicePubKey + ':' + scope);
}

function recordsRoot(domain, scopingID, records) {
  return sha256(Buffer.from(domain + '-state-v1:period:' + scopingID + '\0' + records));
}

function admissionFailureCode(error) {
  const codes = {
    'Invalid enrollment identity or device key': 'invalid_device_key',
    'Invalid nonce or stale ledger beacon': 'invalid_or_expired_beacon',
    'Invalid device signature': 'invalid_device_signature',
    'Invalid enrollment authority signature': 'invalid_enrollment_signature',
    'Invalid payload': 'invalid_payload',
    'Duplicate submission': 'duplicate_submission',
    'Does not own an active submission': 'owner_mismatch',
    'Replacement already exists': 'replacement_exists',
    'Unsupported admission envelope': 'invalid_envelope',
    'Missing recovery co-authorization': 'recovery_unauthorized',
    'Recovery scope mismatch': 'recovery_unauthorized',
    'Invalid recovery co-authorization': 'recovery_unauthorized',
    'Restricted participant': 'participant_restricted',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// snapshot: {records, records_root} from the core's /records/<scope> query.
// submissions: [{op: 'submit'|'replace'|'withdraw', data: {...}}].
// eligibility (optional, the shared eligibility authority's records on the
// ledger): {actions, ownersOf(identityHash) -> Set of that participant's owner
// hashes (recorded at admission, as voting's device records), removalOnly}. A
// rescinded participant still listed leaves with their entry; a restricted one
// is not admitted. removalOnly builds a release with no submissions, the only
// kind a paused scope takes. onAdmit(identityHash, ownerHash) learns each
// admitted entry's owner.
function buildTwoListRelease({ core, tenant, snapshot, submissions, authorityPublicKey, beacons, reconcileKey = null, now = Math.floor(Date.now() / 1000), eligibility = null, onAdmit = null }) {
  const spec = DOMAINS[core] || fail('Unsupported core');
  const records = JSON.parse(snapshot.records);
  const period = records.period;
  const removalOnly = eligibility?.removalOnly === true;
  if (records.contract !== spec.domain + '-records-v1' || !period?.period_id || !(period.status === 'open' || (removalOnly && period.status === 'paused'))) fail('Scope is not open');
  const scopingID = period.period_id;
  if (recordsRoot(spec.domain, scopingID, snapshot.records) !== snapshot.records_root) fail('Snapshot commitment mismatch');
  if (!Array.isArray(submissions) || (removalOnly ? submissions.length : !submissions.length) || submissions.length > MAX_CHANGES) fail('Invalid admission batch');
  const active = require('./eligibility.cjs').activeActions(eligibility?.actions || []);
  const scope = `${tenant}/${core}/${scopingID}`;
  const entries = new Map(records.submissions.map(s => [s.submission_id, { ...s }]));
  const participants = new Map(records.participants.map(p => [p.identity_hash, { ...p }]));
  if (entries.size !== records.submissions.length || participants.size !== records.participants.length || entries.size !== participants.size) fail('Invalid two-list snapshot');
  let newEnrollments = 0;
  const changes = [];
  const admitted = [];
  // The chain re-checks each change against the device's own signature.
  const proof = (op, data, id, payloadJSON, recovery) => changes.push({ op, ...(op !== 'withdraw' ? { submission_id: id } : {}),
    ...(op !== 'submit' ? { old_submission_id: data.old_submission_id } : {}), device_pub_key: data.device_pub_key, submission_nonce: data.submission_nonce,
    beacon_block_hash: data.beacon_block_hash, ...(op !== 'withdraw' ? { payload_json: payloadJSON } : {}), device_sig: data.device_sig, ...(recovery ? { recovery } : {}) });
  for (const [submissionIndex, envelope] of submissions.entries()) {
    try {
      const { op, data } = envelope || {};
      if (!(spec.ops || ['submit', 'replace', 'withdraw']).includes(op) || data?.scoping_id !== scopingID) fail('Unsupported admission envelope');
      if (!deviceKey(data.device_pub_key) || !hex32(data.identity_hash)) fail('Invalid enrollment identity or device key');
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
      const payloadJSON = op === 'withdraw' ? null : data.payload_json;
      let payload = null;
      if (op !== 'withdraw') {
        if (typeof payloadJSON !== 'string' || Buffer.byteLength(payloadJSON) > MAX_PAYLOAD_BYTES) fail('Invalid payload');
        try { payload = JSON.parse(payloadJSON); } catch { fail('Invalid payload'); }
        if (payload === null || typeof payload !== 'object') fail('Invalid payload');
        if (spec.checkPayload) spec.checkPayload(payload, data.device_pub_key);
      }
      const message = deviceMessage(op, data.submission_nonce, scope, payloadJSON);
      if (!pq.verify(pq.publicKeyFromHex(data.device_pub_key), message, data.device_sig)) fail('Invalid device signature');
      const id = sha256(Buffer.concat([Buffer.from(data.beacon_block_hash, 'hex'), Buffer.from(data.submission_nonce, 'hex')]));
      // A per-entry enrollment names its entry: a new submission's own id, or,
      // for a withdraw or replace, the entry it acts on (enrolled for this key).
      const entryId = (op === 'withdraw' || op === 'replace') && hex32(data.old_submission_id) ? data.old_submission_id : id;
      const enrolled = (suffix) => pq.verify(authorityPublicKey, crypto.createHash('sha256').update(data.device_pub_key + scope + data.identity_hash + suffix).digest(), data.idv_attestation_sig);
      if (!((spec.entry && enrolled(':entry:' + entryId)) || (spec.entry !== 'required' && enrolled('')))) fail('Invalid enrollment authority signature');
      const owner = ownerHash(data.device_pub_key, scope);
      if (active.has(data.identity_hash)) fail('Restricted participant');
      if (op === 'submit') {
        const existing = entries.get(id);
        if (existing && participants.has(data.identity_hash) && existing.owner_hash === owner && JSON.stringify(existing.payload) === JSON.stringify(payload)) continue; // already published
        if (participants.has(data.identity_hash) || existing) fail('Duplicate submission');
        entries.set(id, { submission_id: id, payload, owner_hash: owner });
        participants.set(data.identity_hash, { identity_hash: data.identity_hash });
        newEnrollments++;
        proof(op, data, id, payloadJSON);
        admitted.push([data.identity_hash, owner]);
        continue;
      }
      const old = entries.get(data.old_submission_id);
      if (op === 'withdraw' && !old && !participants.has(data.identity_hash)) continue; // already withdrawn
      if (op === 'replace' && !old && entries.get(id)?.owner_hash === owner && participants.has(data.identity_hash)) continue; // already replaced
      // Recovery (a lost key): the enclave's identity approval and the tenant's
      // reconciling authority's co-signature, bound to this op, stand in for
      // the old key. The RA signs only for an entry in this identity's linkage.
      const recovered = data.recovery_authorization !== undefined;
      const chainRecovery = recovered ? require('./recoveryAuthorizations.cjs').verifyTwoListRecoveryApproval(core, op, data, data.recovery_authorization, authorityPublicKey, reconcileKey, now) : null;
      if (!old || (!recovered && old.owner_hash !== owner) || !participants.has(data.identity_hash)) fail('Does not own an active submission');
      entries.delete(data.old_submission_id);
      if (op === 'withdraw') { participants.delete(data.identity_hash); proof(op, data, id, null, chainRecovery); continue; }
      if (entries.has(id)) fail('Replacement already exists');
      entries.set(id, { submission_id: id, payload, owner_hash: owner });
      proof(op, data, id, payloadJSON, chainRecovery);
      admitted.push([data.identity_hash, owner]);
    } catch (error) { error.submissionIndex = submissionIndex; throw error; }
  }
  // Each rescinded participant still listed leaves with their own entry
  // (the chain takes one unproven removal per rescind).
  let removed = 0;
  for (const [identityHash, action] of active) {
    if (action.action_type !== 'rescind' || !participants.has(identityHash)) continue;
    const mine = eligibility.ownersOf(identityHash);
    const entry = [...entries.values()].find((e) => mine.has(e.owner_hash));
    if (!entry) fail('Rescinded participant\'s entry not found');
    entries.delete(entry.submission_id);
    participants.delete(identityHash);
    removed++;
  }
  if (removalOnly && !removed) fail('Nothing to remove');
  if (entries.size !== participants.size) fail('Admission broke count-match');
  if (onAdmit) for (const [identityHash, owner] of admitted) onAdmit(identityHash, owner);
  return {
    contract: spec.domain + '-separated-release-v1', scoping_id: scopingID, expected_records_root: snapshot.records_root,
    submissions: [...entries.values()].sort((a, b) => (a.submission_id < b.submission_id ? -1 : 1)),
    participants: [...participants.values()].sort((a, b) => (a.identity_hash < b.identity_hash ? -1 : 1)),
    new_enrollments: newEnrollments,
    ...(changes.length ? { changes } : {}),
  };
}

// privateKey: the enclave's ML-DSA-65 key (pqKey.cjs), the release authority.
function signTwoListRelease(core, release, privateKey) {
  const spec = DOMAINS[core] || fail('Unsupported core');
  const data = JSON.stringify(release);
  const message = crypto.createHash('sha256').update(spec.domain + '-separated-release-v1\0').update(data).digest();
  return { type: spec.txType, data: release, signature: crypto.sign(null, message, privateKey).toString('base64') };
}

module.exports = { MAX_CHANGES, DOMAINS, deviceMessage, ownerHash, recordsRoot, buildTwoListRelease, signTwoListRelease, admissionFailureCode };
