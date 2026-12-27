const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');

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
// A sealed poll's ballot carries only a commitment while the poll is open
// (core ballotrules.SealedCommitment); the device signs the commitment where
// it would sign choices, and reveals choices and salt while the poll is paused.
function sealedCommitment(pollID, choices, saltHex) {
  return crypto.createHash('sha256').update('shyvoting-sealed-v1\0' + pollID + '\0' + encodeChoices(choices) + '\0' + saltHex).digest('hex');
}
function sealedSigMessage(type, nonce, pollID, commitment) {
  return (type === 6 ? 'update:' : '') + nonce + ':' + pollID + ':sealed:' + commitment;
}
function revealSigMessage(ballotID, pollID, choices, saltHex) {
  return 'reveal:' + ballotID + ':' + pollID + ':' + encodeChoices(choices) + ':' + saltHex;
}
const hex32 = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const voterKey = value => typeof value === 'string' && pq.PUB_HEX.test(value);
const fail = message => { throw new Error(message); };
// /attest answers hex, the tx base64 ([]byte); an ML-DSA-65 signature is 6618
// hex characters or 4412 base64 ones, so the length tells them apart.
const signatureBytes = value => Buffer.from(String(value || ''), /^[0-9a-f]{6618}$/.test(String(value || '')) ? 'hex' : 'base64');
const sameWeight = (existing, weighted, data) => !weighted || existing.weight === data.weight;

function admissionFailureCode(error) {
  const codes = {
    'Invalid enrollment identity or device key': 'invalid_device_key',
    'Invalid nonce or stale ledger beacon': 'invalid_or_expired_beacon',
    'Unsupported submission identifier derivation': 'unsupported_derivation',
    'Invalid voter device signature': 'invalid_device_signature',
    'Invalid enrollment authority signature': 'invalid_enrollment_signature',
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
    'Invalid commitment': 'invalid_commitment',
    'Reveal only while the poll is paused': 'reveal_not_paused',
    'Reveal target is absent': 'reveal_target_absent',
    'Reveal does not match the commitment': 'reveal_mismatch',
    'Invalid membership proof': 'invalid_membership_proof',
    'Duplicate membership tag': 'duplicate_membership_tag',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// enrollmentMessage: what the enrollment authority signed for a device key.
// Thumbprint's polls sign the bare poll id; a shared ledger's tenant polls sign
// the full "tenant/voting/<poll>" scope, so an enrollment for one tenant's poll
// is worthless in another's that reuses the id. A weighted poll's enrollment
// also binds the ballot's weight.
// entry: a per-entry enrollment (a chat message, a cam stream) names the
// entry's own public submission id, so its identity hash, made over that id,
// is recomputable from a fresh sign-in or scan and can't be claimed for
// another entry: the gate checks the id is the submission's own.
function enrollmentMessage(voterPubKey, scope, identityHash, weight, entry) {
  return crypto.createHash('sha256').update(voterPubKey + scope + identityHash + (weight === undefined ? '' : ':weight:' + weight) + (entry === undefined ? '' : ':entry:' + entry)).digest();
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
  const sealed = poll?.sealed === true;
  // A zk poll's cast carries a membership proof (core domain/state/membership.go):
  // the chain verifies it; the gate checks its shape and passes it through.
  const zk = poll?.zk === true;
  const tags = new Set();
  const open = !(poll?.status === 'closed' || now < poll?.start_time || (poll?.end_time > 0 && now >= poll?.end_time));
  // A paused poll takes removals, and on a sealed poll reveals (type 8) only.
  const revealBatch = sealed && Array.isArray(submissions) && submissions.length > 0 && submissions.every(envelope => envelope?.type === 8);
  if (records.contract !== 'shyvoting-inspection-v1' || !poll?.poll_id || (!open && !options.removalOnly && !revealBatch)) fail('Poll is not open');
  const expectedRoot = hash(Buffer.from('shyvoting-state-v2:poll:' + poll.poll_id + '\0' + snapshot.records));
  if (expectedRoot !== snapshot.records_root) fail('Snapshot commitment mismatch');
  if (!Array.isArray(submissions) || submissions.length > 32 || (options.removalOnly ? submissions.length : !submissions.length)) fail('Invalid admission batch');
  const ballots = new Map(records.votes.map(vote => [vote.ballot_id, { ...vote }]));
  const participants = new Map(records.voters.map(voter => [voter.identity_hash, { ...voter }]));
  if (ballots.size !== records.votes.length || participants.size !== records.voters.length || ballots.size !== participants.size) fail('Invalid two-list snapshot');
  const eligibility = require('./eligibility.cjs');
  const restricted = eligibility.activeActions(options.authorityActions);
  const removed = restricted.size ? eligibility.applyRescissions(ballots, participants, restricted, options.ownersOf || (() => new Set())) : 0;
  if (options.removalOnly && !removed) fail('Nothing to remove');
  let newEnrollments = 0;
  const usedSessions = new Set();
  // The chain re-checks each change against the voter key's own signature
  // (core domain/state/separated_release.go); a change names no identity.
  const changes = [];
  const proof = (type, data, fields) => changes.push({ type, voter_pub_key: data.voter_pub_key, voter_sig: data.voter_sig, ...fields });
  for (const [submissionIndex, envelope] of submissions.entries()) {
    try {
    const data = envelope.data;
    if (envelope.type === 8 && sealed && data?.scoping_id === poll.poll_id) {
      if (open) fail('Reveal only while the poll is paused');
      if (!voterKey(data.voter_pub_key)) fail('Invalid enrollment identity or device key');
      const target = ballots.get(data.old_submission_id);
      if (!target || !hex32(target.commitment)) fail('Reveal target is absent');
      if (target.voter_pub_key_hash !== hash('partition-migration-auth:' + data.voter_pub_key + ':' + poll.poll_id)) fail('Update does not own an active ballot');
      const choices = data.choices;
      if (!Array.isArray(choices) || !choices.length || new Set(choices).size !== choices.length || choices.some(choice => !poll.options.includes(choice)) || (poll.voting_method === 'plurality' && choices.length !== 1)) fail('Invalid choices');
      if (!hex32(data.salt)) fail('Reveal does not match the commitment');
      if (!pq.verify(pq.publicKeyFromHex(data.voter_pub_key), revealSigMessage(target.ballot_id, poll.poll_id, choices, data.salt), data.voter_sig)) fail('Invalid voter device signature');
      if (sealedCommitment(poll.poll_id, choices, data.salt) !== target.commitment) fail('Reveal does not match the commitment');
      if (Array.isArray(target.choices) && target.choices.length) {
        if (JSON.stringify(target.choices) === JSON.stringify(choices) && target.salt === data.salt) continue;
        fail('Reveal does not match the commitment');
      }
      ballots.set(target.ballot_id, { ...target, choices: [...choices], salt: data.salt });
      proof(8, data, { old_ballot_id: target.ballot_id, choices: [...choices], salt: data.salt });
      continue;
    }
    if (![2, 6].includes(envelope.type) || data?.scoping_id !== poll.poll_id) fail('Unsupported admission envelope');
    if (data.membership !== undefined && (!zk || envelope.type !== 2)) fail('Unsupported admission envelope');
    if (!voterKey(data.voter_pub_key) || !hex32(data.identity_hash)) fail('Invalid enrollment identity or device key');
    if (restricted.has(data.identity_hash)) fail('Participant is restricted by the eligibility authority');
    const nonce = envelope.type === 2 ? data.submission_nonce : data.new_submission_nonce;
    // On a sealed poll a cast or change carries its commitment and no
    // choices; a change without one is a withdrawal.
    const commitment = sealed ? data.commitment : undefined;
    const sentChoices = envelope.type === 2 ? data.choices : data.new_choices;
    if (sealed) {
      if ((commitment !== undefined || envelope.type === 2) && !hex32(commitment)) fail('Invalid commitment');
      if (Array.isArray(sentChoices) && sentChoices.length) fail('Invalid commitment');
    } else if (data.commitment !== undefined) fail('Invalid commitment');
    const choices = sealed ? [] : sentChoices;
    const sealedCast = sealed && hex32(commitment);
    if (!hex32(nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
    if (!['', undefined, 'nonce_only'].includes(data.submission_identifier_derivation)) fail('Unsupported submission identifier derivation');
    const deviceMessage = sealedCast ? sealedSigMessage(envelope.type, nonce, poll.poll_id, commitment) : deviceSigMessage(envelope.type, nonce, poll.poll_id, choices);
    if (!pq.verify(pq.publicKeyFromHex(data.voter_pub_key), deviceMessage, data.voter_sig)) fail('Invalid voter device signature');
    if (weighted && !(Number.isSafeInteger(data.weight) && data.weight >= 1)) fail('Invalid ballot weight');
    if (!weighted && data.weight !== undefined) fail('Invalid ballot weight');
    const enrollment = enrollmentMessage(data.voter_pub_key, enrollmentScope, data.identity_hash, weighted ? data.weight : undefined);
    if (!pq.verify(authorityPublicKey, enrollment, signatureBytes(data.idv_attestation_sig))) fail('Invalid enrollment authority signature');
    if (!Array.isArray(choices) || new Set(choices).size !== choices.length || choices.some(choice => !poll.options.includes(choice)) || (choices.length && poll.voting_method === 'plurality' && choices.length !== 1)) fail('Invalid choices');
    const ballotID = hash(Buffer.concat([Buffer.from(data.beacon_block_hash, 'hex'), Buffer.from(nonce, 'hex')]));
    let owner = hash('partition-migration-auth:' + data.voter_pub_key + ':' + poll.poll_id);
    // Who owns the record this envelope writes, when not the owner it proves.
    let recordOwner = null;
    if (envelope.type === 6 && !data.recovery_authorization) {
      const recovered = recoveredDevices.find(device => device.identity_hash === data.identity_hash && device.voter_pub_key === data.voter_pub_key);
      const target = ballots.get(data.old_submission_id) || ballots.get(ballotID);
      // Supplemental authorization must not override the original device's ownership.
      if (recovered && target?.voter_pub_key_hash !== owner) owner = recovered.owner_hash;
    }
    let chainRecovery = null;
    if (envelope.type === 6 && data.recovery_authorization) {
      chainRecovery = require('./recoveryAuthorizations.cjs').verifyRecoveryApproval(data, data.recovery_authorization, authorityPublicKey, reconciliationKey, now);
      const previous = ballots.get(data.old_submission_id) || ballots.get(ballotID);
      if (!previous) fail('Recovery target is absent');
      // The recovered ballot passes to the approved new key: the old key is
      // gone, and the chain checks every later change against the new one.
      recordOwner = owner;
      owner = previous.voter_pub_key_hash;
    }
    const change = { nonce, beacon_block_hash: data.beacon_block_hash, ...(sealedCast ? { commitment } : { choices: [...choices] }), ...(chainRecovery ? { recovery: chainRecovery } : {}) };
    // What the ballot says: its choices, or on a sealed poll its commitment.
    const directed = sealedCast || choices.length > 0;
    const sameDirection = existing => sealed ? existing.commitment === commitment : JSON.stringify(existing.choices) === JSON.stringify(choices);
    if (envelope.type === 2) {
      if (!directed) fail('Empty cast');
      const existing = ballots.get(ballotID);
      if (existing && participants.has(data.identity_hash) && existing.voter_pub_key_hash === owner && sameDirection(existing) && sameWeight(existing, weighted, data)) continue;
      if (participants.has(data.identity_hash) || existing) fail('Duplicate cast');
      if (data.didit_session_id) {
        if (usedSessions.has(data.didit_session_id)) fail('Repeated verification session within a batch');
        usedSessions.add(data.didit_session_id);
      }
      let membership;
      if (zk) {
        const m = data.membership || {};
        if (!hex32(m.root) || !hex32(m.tag) || typeof m.proof !== 'string' || !m.proof.length || m.proof.length > 350000 || !/^[A-Za-z0-9+/]+=*$/.test(m.proof)) fail('Invalid membership proof');
        if (tags.has(m.tag)) fail('Duplicate membership tag');
        tags.add(m.tag);
        membership = { root: m.root, tag: m.tag, proof: m.proof };
      }
      newEnrollments++;
      proof(2, data, { ballot_id: ballotID, ...change, ...(membership ? { membership } : {}) });
    } else {
      const existing = ballots.get(ballotID);
      if (directed && existing && participants.has(data.identity_hash) && existing.voter_pub_key_hash === (recordOwner || owner) && sameDirection(existing) && sameWeight(existing, weighted, data)) continue;
      const old = ballots.get(data.old_submission_id);
      if (!directed && !old && !participants.has(data.identity_hash)) continue;
      if (!old || old.voter_pub_key_hash !== owner || !participants.has(data.identity_hash)) fail('Update does not own an active ballot');
      if (ballotID !== data.old_submission_id && ballots.has(ballotID)) fail('Replacement ballot ID already exists');
      ballots.delete(data.old_submission_id);
      proof(6, data, { ...(directed ? { ballot_id: ballotID } : {}), old_ballot_id: data.old_submission_id, ...change });
      if (!directed) { participants.delete(data.identity_hash); continue; }
    }
    const record = { ballot_id: ballotID, choices: [...choices], ...(weighted ? { weight: data.weight } : {}), voter_pub_key_hash: recordOwner || owner, ...(sealed ? { commitment } : {}) };
    ballots.set(ballotID, record);
    participants.set(data.identity_hash, { identity_hash: data.identity_hash });
    } catch (error) { error.submissionIndex = submissionIndex; throw error; }
  }
  if (ballots.size !== participants.size) fail('Admission broke count-match');
  const release = { contract: 'shyvoting-separated-release-v1', scoping_id: poll.poll_id, expected_records_root: expectedRoot,
    ballots: [...ballots.values()].sort((a, b) => a.ballot_id.localeCompare(b.ballot_id)),
    participants: [...participants.values()].sort((a, b) => a.identity_hash.localeCompare(b.identity_hash)), new_enrollments: newEnrollments,
    ...(changes.length ? { changes } : {}) };
  return release;
}

// privateKey: the enclave's ML-DSA-65 key (pqKey.cjs), the release authority.
function signSeparatedRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash('sha256').update('shyvoting-separated-release-v1\0').update(data).digest();
  return { type: 12, data: release, signature: crypto.sign(null, message, privateKey).toString('base64') };
}

module.exports = { encodeChoices, deviceSigMessage, sealedCommitment, sealedSigMessage, revealSigMessage, enrollmentMessage, buildSeparatedRelease, signSeparatedRelease, admissionFailureCode };
