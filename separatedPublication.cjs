const crypto = require('node:crypto');
const { signPq, publicKeyFromHex, voterPqEnrollmentMessage, verifyPq } = require('./pqKey.cjs');

// The device signs the choices too (core ballotrules.VoterDeviceSigMessage /
// BallotUpdateDeviceSigMessage): "[update:]nonce:poll:" + count, then each
// choice as "|<utf8 byte length>:<choice>". A withdrawal signs "0".
function encodeChoices(choices) {
  const list = Array.isArray(choices) ? choices : [];
  return [String(list.length), ...list.map(choice => Buffer.byteLength(String(choice), 'utf8') + ':' + choice)].join('|');
}
function deviceSigMessage(type, nonce, pollID, choices) {
  return (type === 6 ? 'update:' : '') + nonce + ':' + pollID + ':' + encodeChoices(choices);
}
const hex32 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const key = value => crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(value, 'hex')]), format: 'der', type: 'spki' });
const fail = message => { throw new Error(message); };
// /attest answers base64, /identus/attest hex; a 128-hex string is never a
// valid base64 Ed25519 signature (it decodes to 96 bytes), so both are safe.
const signatureBytes = value => Buffer.from(String(value || ''), /^[0-9a-f]{128}$/.test(String(value || '')) ? 'hex' : 'base64');
const sameWeight = (existing, weighted, data) => !weighted || existing.weight === data.weight;

function admissionFailureCode(error) {
  const codes = {
    'Invalid enrollment identity or device key': 'invalid_device_key',
    'Invalid nonce or stale ledger beacon': 'invalid_or_expired_beacon',
    'Unsupported submission identifier derivation': 'unsupported_derivation',
    'Invalid voter device signature': 'invalid_device_signature',
    'Invalid enrollment authority signature': 'invalid_enrollment_signature',
    'Post-quantum voter key required': 'pq_voter_key_required',
    'Invalid post-quantum voter signature': 'invalid_pq_device_signature',
    'Invalid post-quantum enrollment signature': 'invalid_pq_enrollment_signature',
    'Invalid choices': 'invalid_choices',
    'Invalid ballot weight': 'invalid_weight',
    'Empty cast': 'empty_cast',
    'Duplicate cast': 'duplicate_cast',
    'Repeated verification session within a batch': 'duplicate_session',
    'Recovery target is absent': 'recovery_target_absent',
    'Update does not own an active ballot': 'update_owner_mismatch',
    'Replacement ballot ID already exists': 'replacement_exists',
    'Unsupported admission envelope': 'invalid_envelope',
    'Participant is restricted by the eligibility authority': 'eligibility_restricted',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// enrollmentMessage: what the enrollment authority signed for a device key.
// Thumbprint's polls sign the bare poll id; a shared ledger's tenant polls sign
// the full "tenant/voting/<poll>" scope, so an enrollment for one tenant's poll
// is worthless in another's that reuses the id. A weighted poll's enrollment
// also binds the ballot's weight.
function enrollmentMessage(voterPubKey, scope, identityHash, weight) {
  return crypto.createHash('sha256').update(voterPubKey + scope + identityHash + (weight === undefined ? '' : ':weight:' + weight)).digest();
}

// options.enrollmentScope: the scope enrollments were signed for (default the
// poll id, as Thumbprint's relay has always used).
// options.authorityActions: the poll's eligibility-authority records from the
// ledger (eligibility.cjs); options.ownersOf(identity_hash): that
// participant's ballot-ownership hashes. Every release drops rescinded
// participants still listed, with their ballots, and refuses submissions from
// restricted ones. options.removalOnly: a release with no submissions that
// only publishes those removals (also on a paused poll; the chain allows
// nothing else there).
function buildSeparatedRelease(snapshot, submissions, authorityPublicKey, beacons, now = Math.floor(Date.now() / 1000), reconciliationKey = null, recoveredDevices = [], options = {}) {
  const records = JSON.parse(snapshot.records);
  const poll = records.poll;
  const enrollmentScope = options.enrollmentScope || poll?.poll_id;
  const weighted = poll?.weighted === true;
  const open = !(poll?.status === 'closed' || now < poll?.start_time || (poll?.end_time > 0 && now >= poll?.end_time));
  if (records.contract !== 'shyvoting-inspection-v1' || !poll?.poll_id || (!open && !options.removalOnly)) fail('Poll is not open');
  const expectedRoot = hash(Buffer.from('shyvoting-state-v2:poll:' + poll.poll_id + '\0' + snapshot.records));
  if (expectedRoot !== snapshot.records_root) fail('Snapshot commitment mismatch');
  if (!Array.isArray(submissions) || submissions.length > 256 || (options.removalOnly ? submissions.length : !submissions.length)) fail('Invalid admission batch');
  const ballots = new Map(records.votes.map(vote => [vote.ballot_id, { ...vote }]));
  const participants = new Map(records.voters.map(voter => [voter.identity_hash, { ...voter }]));
  if (ballots.size !== records.votes.length || participants.size !== records.voters.length || ballots.size !== participants.size) fail('Invalid two-list snapshot');
  const eligibility = require('./eligibility.cjs');
  const restricted = eligibility.activeActions(options.authorityActions);
  const removed = restricted.size ? eligibility.applyRescissions(ballots, participants, restricted, options.ownersOf || (() => new Set())) : 0;
  if (options.removalOnly && !removed) fail('Nothing to remove');
  let newEnrollments = 0;
  const usedSessions = new Set();
  for (const [submissionIndex, envelope] of submissions.entries()) {
    try {
    const data = envelope.data;
    if (![2, 6].includes(envelope.type) || data?.scoping_id !== poll.poll_id) fail('Unsupported admission envelope');
    if (!hex32(data.voter_pub_key) || !hex32(data.identity_hash)) fail('Invalid enrollment identity or device key');
    if (restricted.has(data.identity_hash)) fail('Participant is restricted by the eligibility authority');
    const nonce = envelope.type === 2 ? data.submission_nonce : data.new_submission_nonce;
    const choices = envelope.type === 2 ? data.choices : data.new_choices;
    if (!hex32(nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
    if (!['', undefined, 'nonce_only'].includes(data.submission_identifier_derivation)) fail('Unsupported submission identifier derivation');
    const deviceMessage = deviceSigMessage(envelope.type, nonce, poll.poll_id, choices);
    if (!crypto.verify(null, Buffer.from(deviceMessage), key(data.voter_pub_key), Buffer.from(data.voter_sig || '', 'base64'))) fail('Invalid voter device signature');
    if (weighted && !(Number.isSafeInteger(data.weight) && data.weight >= 1)) fail('Invalid ballot weight');
    if (!weighted && data.weight !== undefined) fail('Invalid ballot weight');
    const enrollment = enrollmentMessage(data.voter_pub_key, enrollmentScope, data.identity_hash, weighted ? data.weight : undefined);
    if (!crypto.verify(null, enrollment, authorityPublicKey, signatureBytes(data.idv_attestation_sig))) fail('Invalid enrollment authority signature');
    // Hybrid voter key: both signatures, each bound by the enclave's own key of the
    // same kind. Required from options.pqRequiredFrom (unix seconds); before
    // that, a present ML-DSA-65 signature is still always checked.
    if (data.voter_pub_key_pq !== undefined || data.voter_sig_pq !== undefined || data.idv_attestation_sig_pq !== undefined) {
      if (!options.pqPublicKey) fail('Invalid post-quantum enrollment signature');
      let voterPq;
      try { voterPq = publicKeyFromHex(data.voter_pub_key_pq); } catch { fail('Invalid post-quantum voter signature'); }
      if (!verifyPq(options.pqPublicKey, voterPqEnrollmentMessage(data.voter_pub_key, data.voter_pub_key_pq, enrollmentScope, data.identity_hash, weighted ? data.weight : undefined), data.idv_attestation_sig_pq)) fail('Invalid post-quantum enrollment signature');
      if (!verifyPq(voterPq, deviceMessage, data.voter_sig_pq)) fail('Invalid post-quantum voter signature');
    } else if (Number.isSafeInteger(options.pqRequiredFrom) && now >= options.pqRequiredFrom) {
      fail('Post-quantum voter key required');
    }
    if (!Array.isArray(choices) || new Set(choices).size !== choices.length || choices.some(choice => !poll.options.includes(choice)) || (choices.length && poll.voting_method === 'plurality' && choices.length !== 1)) fail('Invalid choices');
    const ballotID = hash(Buffer.concat([Buffer.from(data.beacon_block_hash, 'hex'), Buffer.from(nonce, 'hex')]));
    let owner = hash('partition-migration-auth:' + data.voter_pub_key + ':' + poll.poll_id);
    if (envelope.type === 6 && !data.recovery_authorization) {
      const recovered = recoveredDevices.find(device => device.identity_hash === data.identity_hash && device.voter_pub_key === data.voter_pub_key);
      const target = ballots.get(data.old_submission_id) || ballots.get(ballotID);
      // Supplemental authorization must not override the original device's ownership.
      if (recovered && target?.voter_pub_key_hash !== owner) owner = recovered.owner_hash;
    }
    if (envelope.type === 6 && data.recovery_authorization) {
      require('./recoveryAuthorizations.cjs').verifyRecoveryApproval(data, data.recovery_authorization, authorityPublicKey, reconciliationKey, now,
        { pqPublicKey: options.pqPublicKey, pqRequired: Number.isSafeInteger(options.pqRequiredFrom) && now >= options.pqRequiredFrom, reconcilePqKey: options.reconcilePqKey || null });
      const previous = ballots.get(data.old_submission_id) || ballots.get(ballotID);
      if (!previous) fail('Recovery target is absent');
      owner = previous.voter_pub_key_hash;
    }
    if (envelope.type === 2) {
      if (!choices.length) fail('Empty cast');
      const existing = ballots.get(ballotID);
      if (existing && participants.has(data.identity_hash) && existing.voter_pub_key_hash === owner && JSON.stringify(existing.choices) === JSON.stringify(choices) && sameWeight(existing, weighted, data)) continue;
      if (participants.has(data.identity_hash) || existing) fail('Duplicate cast');
      if (data.didit_session_id) {
        if (usedSessions.has(data.didit_session_id)) fail('Repeated verification session within a batch');
        usedSessions.add(data.didit_session_id);
      }
      newEnrollments++;
    } else {
      const existing = ballots.get(ballotID);
      if (choices.length && existing && participants.has(data.identity_hash) && existing.voter_pub_key_hash === owner && JSON.stringify(existing.choices) === JSON.stringify(choices) && sameWeight(existing, weighted, data)) continue;
      const old = ballots.get(data.old_submission_id);
      if (!choices.length && !old && !participants.has(data.identity_hash)) continue;
      if (!old || old.voter_pub_key_hash !== owner || !participants.has(data.identity_hash)) fail('Update does not own an active ballot');
      if (ballotID !== data.old_submission_id && ballots.has(ballotID)) fail('Replacement ballot ID already exists');
      ballots.delete(data.old_submission_id);
      if (!choices.length) { participants.delete(data.identity_hash); continue; }
    }
    ballots.set(ballotID, weighted ? { ballot_id: ballotID, choices: [...choices], weight: data.weight, voter_pub_key_hash: owner } : { ballot_id: ballotID, choices: [...choices], voter_pub_key_hash: owner });
    participants.set(data.identity_hash, { identity_hash: data.identity_hash });
    } catch (error) { error.submissionIndex = submissionIndex; throw error; }
  }
  if (ballots.size !== participants.size) fail('Admission broke count-match');
  const release = { contract: 'shyvoting-separated-release-v1', scoping_id: poll.poll_id, expected_records_root: expectedRoot,
    ballots: [...ballots.values()].sort((a, b) => a.ballot_id.localeCompare(b.ballot_id)),
    participants: [...participants.values()].sort((a, b) => a.identity_hash.localeCompare(b.identity_hash)), new_enrollments: newEnrollments };
  return release;
}

// pq: the enclave's ML-DSA-65 key (pqKey.cjs); when given, the release
// carries both signatures of the hybrid authority.
function signSeparatedRelease(release, privateKey, pq) {
  const data = JSON.stringify(release);
  const message = crypto.createHash('sha256').update('shyvoting-separated-release-v1\0').update(data).digest();
  const signaturePq = signPq(pq, message);
  return { type: 12, data: release, signature: crypto.sign(null, message, privateKey).toString('base64'), ...(signaturePq ? { signature_pq: signaturePq } : {}) };
}

module.exports = { encodeChoices, deviceSigMessage, enrollmentMessage, buildSeparatedRelease, signSeparatedRelease, admissionFailureCode };
