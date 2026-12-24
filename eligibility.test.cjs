const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const e = require('./eligibility.cjs');
const { buildSeparatedRelease } = require('./separatedPublication.cjs');

test('messages match core protocol/eligibility byte for byte', () => {
  const nonce = '01'.repeat(32);
  assert.equal(e.actionId(nonce), '919fcd1d8b2eb89d432e24949a6b244709c3b1f1a6a8676c2cce6587347a23cb');
  const commitment = e.targetCommitment('document:P:USA:123456789', Buffer.from('0123456789abcdef0123456789abcdef'));
  assert.equal(commitment, '0863628b10a2d89360830c8c6555362fec09caf80223de3ad43599323fa09832');
  const request = e.requestMessage('poll-1', nonce, 'rescind', 'not on the voter roll', commitment, '');
  assert.equal(request.toString('hex'), 'bc5260b96b70709732adec8eff5594304be2c75ab9e5cf7352db52a4e7ec57a5');
  assert.equal(e.cosignMessage(request, 'ab' + commitment.slice(2)).toString('hex'), '6b81e19ea7efbac67de100ee4ddedef399a5b836390b97a805b3540e60498389');
  assert.equal(e.flushMessage('poll-1', 1700000000).toString(), 'shyware-eligibility-flush:v1:poll-1:1700000000');
  assert.throws(() => e.actionId('01'), /nonce/);
});

test('only the authority signs a request; restores reference an action', () => {
  const authority = crypto.generateKeyPairSync('ml-dsa-65'), stranger = crypto.generateKeyPairSync('ml-dsa-65');
  const body = { action_type: 'rescind', action_nonce: '02'.repeat(32), reason: 'ineligible', target_commitment: 'c'.repeat(64) };
  const sign = (key, b) => crypto.sign(null, e.requestMessage('p', b.action_nonce, b.action_type, b.reason, b.target_commitment, b.referenced_action_id || ''), key).toString('base64');
  assert.ok(e.verifyRequest({ ...body, authority_sig: sign(authority.privateKey, body) }, 'p', authority.publicKey).id);
  assert.throws(() => e.verifyRequest({ ...body, authority_sig: sign(stranger.privateKey, body) }, 'p', authority.publicKey), /signature/);
  assert.throws(() => e.verifyRequest({ ...body, authority_sig: sign(authority.privateKey, body) }, 'other', authority.publicKey), /signature/);
  assert.throws(() => e.verifyRequest({ ...body, action_type: 'restore' }, 'p', authority.publicKey), /references/);
  assert.throws(() => e.verifyRequest({ ...body, action_type: 'erase' }, 'p', authority.publicKey), /Unknown/);
});

const hash = (v) => crypto.createHash('sha256').update(v).digest('hex');
const poll = (status, end) => ({ poll_id: 'poll', options: ['yes', 'no'], voting_method: 'plurality', status, start_time: 0, end_time: end });
function snapshot(p, votes, voters) {
  const records = JSON.stringify({ contract: 'shyvoting-inspection-v1', poll: p, votes, voters });
  return { records, records_root: hash('shyvoting-state-v2:poll:poll\0' + records) };
}
const keyX = 'a1'.repeat(1952), keyY = 'b2'.repeat(1952);
const X = '1'.repeat(64), Y = '2'.repeat(64);
const owner = (k) => hash('partition-migration-auth:' + k + ':poll');
const votes = [{ ballot_id: 'd'.repeat(64), choices: ['yes'], voter_pub_key_hash: owner(keyY) }, { ballot_id: 'e'.repeat(64), choices: ['no'], voter_pub_key_hash: owner(keyX) }];
const voters = [{ identity_hash: X }, { identity_hash: Y }];
const ownersOf = (id) => e.ownerHashes('poll', id === X ? [keyX] : id === Y ? [keyY] : [], []);
const auth = crypto.generateKeyPairSync('ml-dsa-65').publicKey;

test('the gate drops a rescinded pair, even from a paused poll, and only that', () => {
  const actions = [{ action_id: 'a1', action_type: 'rescind', identity_hash: X }];
  for (const p of [poll('open', 0), poll('closed', 0)]) {
    const release = buildSeparatedRelease(snapshot(p, votes, voters), [], auth, {}, 100, null, [], { removalOnly: true, authorityActions: actions, ownersOf });
    assert.deepEqual(release.ballots.map((b) => b.ballot_id), ['d'.repeat(64)], 'X\'s ballot (found by its key) leaves');
    assert.deepEqual(release.participants, [{ identity_hash: Y }]);
    assert.equal(release.new_enrollments, 0);
  }
  assert.throws(() => buildSeparatedRelease(snapshot(poll('closed', 0), votes, voters), [], auth, {}, 100, null, [], { removalOnly: true, authorityActions: [], ownersOf }), /Nothing to remove/);
  assert.throws(() => buildSeparatedRelease(snapshot(poll('closed', 0), votes, voters), [{}], auth, {}, 100, null, [], { authorityActions: actions, ownersOf }), /not open/);
  const restored = [...actions, { action_id: 'a2', action_type: 'restore', identity_hash: X, referenced_action_id: 'a1' }];
  assert.throws(() => buildSeparatedRelease(snapshot(poll('open', 0), votes, voters), [], auth, {}, 100, null, [], { removalOnly: true, authorityActions: restored, ownersOf }), /Nothing to remove/);
  assert.throws(() => buildSeparatedRelease(snapshot(poll('open', 0), votes, voters), [], auth, {}, 100, null, [], { removalOnly: true, authorityActions: actions, ownersOf: () => new Set() }), /ballot not found/);
});

test('a restricted participant\'s submissions are refused', () => {
  const actions = [{ action_id: 'a1', action_type: 'freeze', identity_hash: X }];
  const submission = { type: 2, data: { scoping_id: 'poll', voter_pub_key: keyX, identity_hash: X } };
  assert.throws(() => buildSeparatedRelease(snapshot(poll('open', 0), votes, voters), [submission], auth, {}, 100, null, [], { authorityActions: actions, ownersOf }), (err) => {
    assert.equal(require('./separatedPublication.cjs').admissionFailureCode(err), 'eligibility_restricted');
    return true;
  });
});
