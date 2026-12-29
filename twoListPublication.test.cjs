const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { deviceMessage, ownerHash, recordsRoot, buildTwoListRelease, signTwoListRelease, admissionFailureCode } = require('./twoListPublication.cjs');

const sha = v => crypto.createHash('sha256').update(v).digest('hex');
const enclave = crypto.generateKeyPairSync('ml-dsa-65');
const BEACON = sha('block-7');
const beacons = { 7: BEACON };

// The core's /records/<scope> snapshot, in the exact shape release.go emits.
function snapshotOf(submissions = [], participants = []) {
  const records = JSON.stringify({ contract: 'shystore-records-v1',
    period: { period_id: 'vault', domain_type: 'shystore', start_time: 1, status: 'open', created_at: 1 },
    submissions, participants });
  return { records, records_root: recordsRoot('shystore', 'vault', records) };
}

function device() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
  return { pub: require('./pqKey.cjs').rawPublicHex(publicKey), priv: privateKey };
}

// A participant enrolled for keybox/store/vault, and the envelopes their device makes.
// entry: enroll each envelope for its own submission id (chat, cam); a
// function picks the id it names instead (to try claiming another's).
function participant(name, enrollScope = 'keybox/store/vault', scope = 'keybox/store/vault', { entry = false } = {}) {
  const d = device();
  const identity = sha('person:' + name);
  const enrollFor = (suffix) => crypto.sign(null, crypto.createHash('sha256').update(d.pub + enrollScope + identity + suffix).digest(), enclave.privateKey).toString('base64');
  const plain = enrollFor('');
  const envelope = (op, payload, extra = {}) => {
    const nonce = crypto.randomBytes(32).toString('hex');
    const ownId = sha(Buffer.concat([Buffer.from(BEACON, 'hex'), Buffer.from(nonce, 'hex')]));
    const enrollment = entry ? enrollFor(':entry:' + (typeof entry === 'function' ? entry(ownId) : ownId)) : plain;
    const payloadJSON = payload == null ? null : JSON.stringify(payload);
    return { op, data: { scoping_id: 'vault', device_pub_key: d.pub, identity_hash: identity, idv_attestation_sig: enrollment,
      submission_nonce: nonce, beacon_block_hash: BEACON, beacon_block_height: 7,
      ...(payloadJSON == null ? {} : { payload_json: payloadJSON }),
      device_sig: crypto.sign(null, Buffer.from(deviceMessage(op, nonce, scope, payloadJSON)), d.priv).toString('base64'), ...extra } };
  };
  const idOf = env => sha(Buffer.concat([Buffer.from(BEACON, 'hex'), Buffer.from(env.data.submission_nonce, 'hex')]));
  return { d, identity, envelope, idOf, owner: ownerHash(d.pub, scope) };
}

const build = (snapshot, submissions) => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot, submissions, authorityPublicKey: enclave.publicKey, beacons });

test('submit, replay, replace and withdraw by the owner', () => {
  const alice = participant('alice');
  const bob = participant('bob');
  const a1 = alice.envelope('submit', { commitment: 'a1' });
  const b1 = bob.envelope('submit', { commitment: 'b1' });
  const release = build(snapshotOf(), [a1, b1]);
  assert.equal(release.contract, 'shystore-separated-release-v1');
  assert.equal(release.submissions.length, 2);
  assert.equal(release.new_enrollments, 2);
  assert.deepEqual(release.participants.map(p => p.identity_hash), [alice.identity, bob.identity].sort());
  assert.ok(release.submissions[0].submission_id < release.submissions[1].submission_id, 'sorted independently');
  const lists = JSON.stringify({ submissions: release.submissions, participants: release.participants });
  assert.ok(!lists.includes(alice.d.pub), 'no device key in either list');
  assert.ok(!lists.includes(a1.data.submission_nonce), 'no nonce in either list');
  // The chain re-checks each change against the device's own signature; a
  // change names no identity hash.
  assert.equal(release.changes.length, 2);
  assert.ok(release.changes.some(c => c.op === 'submit' && c.device_pub_key === alice.d.pub && c.device_sig === a1.data.device_sig));
  assert.ok(!JSON.stringify(release.changes).includes(alice.identity) && !JSON.stringify(release.changes).includes(bob.identity), 'no identity hash in the changes');

  const after = snapshotOf(release.submissions, release.participants);
  assert.equal(build(after, [a1]).new_enrollments, 0, 'a replayed submit is a no-op');
  assert.throws(() => build(after, [alice.envelope('submit', { commitment: 'again' })]), /Duplicate/);

  const a2 = alice.envelope('replace', { commitment: 'a2' }, { old_submission_id: alice.idOf(a1) });
  const replaced = build(after, [a2]);
  assert.ok(replaced.submissions.some(s => s.submission_id === alice.idOf(a2) && s.payload.commitment === 'a2' && s.owner_hash === alice.owner));
  assert.ok(!replaced.submissions.some(s => s.submission_id === alice.idOf(a1)));

  // Bob can't replace or withdraw Alice's secret, even naming it.
  assert.throws(() => build(after, [bob.envelope('replace', { x: 1 }, { old_submission_id: alice.idOf(a1) })]), /own/);
  const withdrawn = build(after, [alice.envelope('withdraw', null, { old_submission_id: alice.idOf(a1) })]);
  assert.equal(withdrawn.submissions.length, 1);
  assert.deepEqual(withdrawn.participants, [{ identity_hash: bob.identity }]);
});

test('refusals name the failing submission', () => {
  const alice = participant('alice');
  const eve = participant('eve', 'other-tenant/store/vault'); // enrolled for another tenant's bucket
  const cases = [
    [eve.envelope('submit', { c: 1 }), 'invalid_enrollment_signature'],
    [{ ...alice.envelope('submit', { c: 1 }), data: { ...alice.envelope('submit', { c: 1 }).data, beacon_block_height: 8 } }, 'invalid_or_expired_beacon'],
    [{ ...alice.envelope('submit', { c: 1 }), data: { ...alice.envelope('submit', { c: 1 }).data, payload_json: '{"c":2}' } }, 'invalid_device_signature'],
    [alice.envelope('submit', 'not-an-object'), 'invalid_payload'],
  ];
  for (const [env, code] of cases) {
    try { build(snapshotOf(), [participant('ok').envelope('submit', { ok: 1 }), env]); assert.fail('accepted ' + code); }
    catch (error) { assert.equal(admissionFailureCode(error), code); assert.equal(error.submissionIndex, 1); }
  }
  const tampered = snapshotOf();
  tampered.records_root = sha('other');
  assert.throws(() => build(tampered, [alice.envelope('submit', { c: 1 })]), /Snapshot commitment/);
});

test('the signature covers the exact release JSON', () => {
  const alice = participant('alice');
  const signed = signTwoListRelease('store', build(snapshotOf(), [alice.envelope('submit', { c: 1 })]), enclave.privateKey);
  assert.equal(signed.type, 8);
  const message = crypto.createHash('sha256').update('shystore-separated-release-v1\0').update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, message, enclave.publicKey, Buffer.from(signed.signature, 'base64')));
});

test('chat: a mailbox release is shychat\'s, signed for its own domain', () => {
  const records = JSON.stringify({ contract: 'shychat-records-v1',
    period: { period_id: 'vault', domain_type: 'shychat', start_time: 1, status: 'open', created_at: 1 }, submissions: [], participants: [] });
  const snapshot = { records, records_root: recordsRoot('shychat', 'vault', records) };
  const alice = participant('alice', 'keybox/chat/vault', 'keybox/chat/vault');
  const release = buildTwoListRelease({ core: 'chat', tenant: 'keybox', snapshot, submissions: [alice.envelope('submit', { sealed: 'c1' })],
    authorityPublicKey: enclave.publicKey, beacons });
  assert.equal(release.contract, 'shychat-separated-release-v1');
  assert.equal(release.submissions.length, 1);
  const signed = signTwoListRelease('chat', release, enclave.privateKey);
  assert.equal(signed.type, 7);
  const message = crypto.createHash('sha256').update('shychat-separated-release-v1\0').update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, message, enclave.publicKey, Buffer.from(signed.signature, 'base64')));
  assert.throws(() => buildTwoListRelease({ core: 'chat', tenant: 'keybox', snapshot, submissions: [participant('bob').envelope('submit', { sealed: 'x' })],
    authorityPublicKey: enclave.publicKey, beacons }), /./, 'a store enrollment is worthless for a mailbox');
});

test('cam: a stream registration names its own device key, only adds, and is shycam\'s', () => {
  const records = JSON.stringify({ contract: 'shycam-records-v1',
    period: { period_id: 'vault', domain_type: 'shycam', start_time: 1, status: 'open', created_at: 1 }, submissions: [], participants: [] });
  const snapshot = { records, records_root: recordsRoot('shycam', 'vault', records) };
  const scope = 'pass/cam/vault';
  const build = submissions => buildTwoListRelease({ core: 'cam', tenant: 'pass', snapshot, submissions, authorityPublicKey: enclave.publicKey, beacons });
  const alice = participant('alice', scope, scope, { entry: true });
  const keyHash = sha(Buffer.from(alice.d.pub, 'hex'));
  const release = build([alice.envelope('submit', { stream_key: keyHash, kind: 'live' })]);
  assert.equal(release.contract, 'shycam-separated-release-v1');
  assert.deepEqual(release.submissions[0].payload, { stream_key: keyHash, kind: 'live' });
  const signed = signTwoListRelease('cam', release, enclave.privateKey);
  assert.equal(signed.type, 2);
  const message = crypto.createHash('sha256').update('shycam-separated-release-v1\0').update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, message, enclave.publicKey, Buffer.from(signed.signature, 'base64')));

  // Another key's hash, an unknown kind, or extra fields are refused.
  assert.throws(() => build([alice.envelope('submit', { stream_key: sha('other key'), kind: 'live' })]), /Invalid payload/);
  assert.throws(() => build([alice.envelope('submit', { stream_key: keyHash, kind: 'radio' })]), /Invalid payload/);
  assert.throws(() => build([alice.envelope('submit', { stream_key: keyHash, kind: 'live', title: 'x' })]), /Invalid payload/);
  // A registration is never replaced or withdrawn.
  const after = snapshotOf(release.submissions, release.participants);
  const asCam = { records: after.records.replaceAll('shystore', 'shycam') };
  asCam.records_root = recordsRoot('shycam', 'vault', asCam.records);
  assert.throws(() => buildTwoListRelease({ core: 'cam', tenant: 'pass', snapshot: asCam, authorityPublicKey: enclave.publicKey, beacons,
    submissions: [alice.envelope('withdraw', null, { old_submission_id: release.submissions[0].submission_id })] }), /Unsupported admission envelope/);
  // A plain enrollment, or one naming another stream's id, is refused.
  const carol = participant('carol', scope, scope);
  assert.throws(() => build([carol.envelope('submit', { stream_key: sha(Buffer.from(carol.d.pub, 'hex')), kind: 'live' })]), /enrollment authority/);
  const thief = participant('mallory', scope, scope, { entry: () => release.submissions[0].submission_id });
  assert.throws(() => build([thief.envelope('submit', { stream_key: sha(Buffer.from(thief.d.pub, 'hex')), kind: 'live' })]), /enrollment authority/);
  // A store enrollment is worthless for a channel.
  assert.throws(() => build([participant('bob').envelope('submit', { stream_key: keyHash, kind: 'live' })]), /./);
});

test('recovery: a new key replaces or withdraws a lost key\'s entry only with the enclave\'s approval and the RA\'s co-signature', () => {
  const approvals = require('./recoveryAuthorizations.cjs');
  const ra = crypto.generateKeyPairSync('ml-dsa-65');
  const domain = (d, p) => crypto.createHash('sha256').update(d + '\0' + p).digest();
  const lost = participant('alice');
  const bob = participant('bob');
  const a1 = lost.envelope('submit', { commitment: 'a1' });
  const first = build(snapshotOf(), [a1, bob.envelope('submit', { commitment: 'b1' })]);
  const after = snapshotOf(first.submissions, first.participants);
  const fresh = participant('alice'); // the same person, re-verified on a new phone: a new key, the same identity hash
  const authorize = (env, { core = 'store', op = env.op, raKey = ra.privateKey } = {}) => {
    const a = approvals.createTwoListRecoveryApproval(core, op, env.data, enclave.privateKey);
    return { ...env, data: { ...env.data, recovery_authorization: { ...a, reconciliation_signature: crypto.sign(null, domain('shyware-two-list-reconcile-v1', a.payload), raKey).toString('base64'),
      chain_reconciliation_signature: crypto.sign(null, domain('shyware-two-list-chain-reconcile-v1', a.chain_payload), raKey).toString('base64') } } };
  };
  const withRA = (snapshot, subs) => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot, submissions: subs, authorityPublicKey: enclave.publicKey, beacons, reconcileKey: ra.publicKey });

  const a2 = fresh.envelope('replace', { commitment: 'a2' }, { old_submission_id: lost.idOf(a1) });
  assert.throws(() => withRA(after, [a2]), /own/, 'a new key alone owns nothing');
  const replaced = withRA(after, [authorize(a2)]);
  assert.ok(replaced.submissions.some(s => s.submission_id === fresh.idOf(a2) && s.owner_hash === fresh.owner), 'the new key owns the replacement');
  assert.ok(!replaced.submissions.some(s => s.submission_id === lost.idOf(a1)));
  assert.equal(replaced.participants.length, 2, 'count-match holds');
  const rc = replaced.changes.find(c => c.op === 'replace');
  assert.ok(rc.recovery && !Buffer.from(rc.recovery.payload, 'base64').toString().includes(lost.identity), 'the chain approval names no identity');
  const missingChain = authorize(a2); delete missingChain.data.recovery_authorization.chain_reconciliation_signature;
  assert.throws(() => withRA(after, [missingChain]), /Invalid recovery/, 'the RA must co-sign the chain approval too');

  assert.throws(() => withRA(after, [authorize(a2, { raKey: crypto.generateKeyPairSync('ml-dsa-65').privateKey })]), /Invalid recovery/, 'only the tenant\'s RA co-signs');
  assert.throws(() => build(after, [authorize(a2)]), /Missing recovery/, 'no RA key, no recovery');
  assert.throws(() => withRA(after, [authorize(a2, { op: 'withdraw' })]), /Recovery scope mismatch/, 'bound to the op');
  assert.throws(() => withRA(after, [authorize(a2, { core: 'chat' })]), /Recovery scope mismatch/, 'bound to the core');
  const tampered = authorize(a2);
  tampered.data.payload_json = JSON.stringify({ commitment: 'other' });
  assert.throws(() => withRA(after, [tampered]), /Recovery scope mismatch|Invalid device signature/, 'bound to the payload');
  const voteApproval = approvals.createRecoveryApproval({ ...a2.data, voter_pub_key: a2.data.device_pub_key, new_submission_nonce: a2.data.submission_nonce }, lost.idOf(a1), '', enclave.privateKey);
  assert.throws(() => withRA(after, [{ ...a2, data: { ...a2.data, recovery_authorization: { ...voteApproval, reconciliation_signature: crypto.sign(null, domain('shyvoting-reconcile-v1', voteApproval.payload), ra.privateKey).toString('base64') } } }]),
    /Recovery scope mismatch/, 'a voting approval is not a two-list one');

  const w = authorize(fresh.envelope('withdraw', null, { old_submission_id: lost.idOf(a1) }));
  const withdrawn = withRA(after, [w]);
  assert.deepEqual(withdrawn.participants, [{ identity_hash: bob.identity }]);
  assert.equal(withdrawn.submissions.length, 1);
  assert.equal(admissionFailureCode(new Error('Invalid recovery co-authorization')), 'recovery_unauthorized');
});

test('the eligibility authority: a rescinded pair leaves, a restricted participant is not admitted', () => {
  const alice = participant('alice');
  const bob = participant('bob');
  const owners = new Map();
  const first = buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: snapshotOf(), submissions: [alice.envelope('submit', { c: 'a' }), bob.envelope('submit', { c: 'b' })],
    authorityPublicKey: enclave.publicKey, beacons, onAdmit: (id, owner) => owners.set(id, new Set([owner])) });
  assert.deepEqual([...owners.keys()].sort(), [alice.identity, bob.identity].sort(), 'the gate learns each admitted owner');
  const listed = snapshotOf(first.submissions, first.participants);
  const actions = [{ action_id: 'r1', action_type: 'rescind', identity_hash: alice.identity }];
  const eligibility = (extra = {}) => ({ actions, ownersOf: (id) => owners.get(id) || new Set(), ...extra });

  const carol = participant('carol');
  const next = buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: listed, submissions: [carol.envelope('submit', { c: 'c' })], authorityPublicKey: enclave.publicKey, beacons, eligibility: eligibility() });
  assert.deepEqual(next.participants.map((p) => p.identity_hash).sort(), [bob.identity, carol.identity].sort());
  assert.ok(!next.submissions.some((s) => s.owner_hash === alice.owner), 'her own entry left with her');
  assert.equal(next.new_enrollments, 1);

  assert.throws(() => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: listed, submissions: [alice.envelope('replace', { c: 'x' }, { old_submission_id: first.submissions.find((s) => s.owner_hash === alice.owner).submission_id })],
    authorityPublicKey: enclave.publicKey, beacons, eligibility: eligibility() }), /Restricted participant/);

  // A paused scope takes only the removal.
  const paused = JSON.parse(listed.records);
  paused.period.status = 'paused';
  const pausedSnap = { records: JSON.stringify(paused), records_root: recordsRoot('shystore', 'vault', JSON.stringify(paused)) };
  const removal = buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: pausedSnap, submissions: [], authorityPublicKey: enclave.publicKey, beacons, eligibility: eligibility({ removalOnly: true }) });
  assert.equal(removal.submissions.length, 1);
  assert.equal(removal.new_enrollments, 0);
  assert.throws(() => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: pausedSnap, submissions: [carol.envelope('submit', { c: 'c' })], authorityPublicKey: enclave.publicKey, beacons, eligibility: eligibility() }), /not open/);
  assert.throws(() => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: pausedSnap, submissions: [], authorityPublicKey: enclave.publicKey, beacons, eligibility: { actions: [], ownersOf: () => new Set(), removalOnly: true } }), /Nothing to remove/);
  assert.throws(() => buildTwoListRelease({ core: 'store', tenant: 'keybox', snapshot: listed, submissions: [carol.envelope('submit', { c: 'c' })], authorityPublicKey: enclave.publicKey, beacons, eligibility: { actions, ownersOf: () => new Set() } }), /entry not found/);
});

test('chat: a message enrolled for its own entry is withdrawn by its key under that same enrollment; one naming another entry is refused', () => {
  const records = JSON.stringify({ contract: 'shychat-records-v1',
    period: { period_id: 'vault', domain_type: 'shychat', start_time: 1, status: 'open', created_at: 1 }, submissions: [], participants: [] });
  const scope = 'shychat/chat/vault';
  const build = (snapshot, submissions) => buildTwoListRelease({ core: 'chat', tenant: 'shychat', snapshot, submissions, authorityPublicKey: enclave.publicKey, beacons });
  let names = null; // the entry id the next enrollment names (null: the envelope's own)
  const alice = participant('alice', scope, scope, { entry: (own) => names ?? own });
  const release = build({ records, records_root: recordsRoot('shychat', 'vault', records) }, [alice.envelope('submit', { sealed: 'm1' })]);
  const sent = release.submissions[0].submission_id;
  const after = snapshotOf(release.submissions, release.participants);
  const asChat = { records: after.records.replaceAll('shystore', 'shychat') };
  asChat.records_root = recordsRoot('shychat', 'vault', asChat.records);
  names = sha('another entry');
  assert.throws(() => build(asChat, [alice.envelope('withdraw', null, { old_submission_id: sent })]), /enrollment authority/);
  names = sent; // the message's own enrollment, kept with its key
  const gone = build(asChat, [alice.envelope('withdraw', null, { old_submission_id: sent })]);
  assert.equal(gone.submissions.length, 0);
  assert.equal(gone.participants.length, 0);
});
