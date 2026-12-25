const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');
const { recordsRoot } = require('./twoListPublication.cjs');
const N = require('./notesPublication.cjs');

const sha = v => crypto.createHash('sha256').update(v).digest('hex');
const enclave = crypto.generateKeyPairSync('ml-dsa-65');
const ctx = { keys: N.notesKeys(crypto.randomBytes(32)), publicKey: enclave.publicKey, privateKey: enclave.privateKey };
const BEACON = sha('block-9');
const beacons = { 9: BEACON };
const TENANT = 'oneway';
const ASSET = 'usd';
const sign = (priv, msg) => crypto.sign(null, msg, priv).toString('base64');

function keyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
  return { pub: pq.rawPublicHex(publicKey), priv: privateKey };
}
const authority = keyPair();

// The core's /records/<asset> snapshot, in the shape release.go emits.
function snapshotOf(release) {
  const records = JSON.stringify({ contract: 'shynotes-records-v1',
    period: { period_id: ASSET, domain_type: 'shynotes', start_time: 1, status: 'open', created_at: 1 },
    submissions: release ? release.submissions : [], participants: release ? release.participants : [] });
  return { records, records_root: recordsRoot('shynotes', ASSET, records) };
}

// A payee: an enrollment for oneway/notes/receive and the address issued from it.
function payee(name) {
  const spend = keyPair();
  const identity = sha('person:' + name);
  const kem_pub = crypto.randomBytes(1184).toString('hex');
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + N.RECEIVE_SCOPE(TENANT) + identity).digest());
  const address = N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, identity_hash: identity, idv_attestation_sig: enrollment,
    proof: sign(spend.priv, Buffer.from(N.addressRequestMessage(TENANT, kem_pub))) }, ctx);
  return { spend, identity, address };
}

// What a payer makes for an address (the tag would come from the KEM's shared secret).
function output(to, amount) {
  const tag = crypto.randomBytes(32).toString('hex');
  return { amount, kem_ct: crypto.randomBytes(1088).toString('base64'), owner_hash: N.noteOwner(to.address.spend_pub, tag), tag, address: to.address };
}

function envelope(op, fields, signers = [], authorityKey = null) {
  const data = { scoping_id: ASSET, submission_nonce: crypto.randomBytes(32).toString('hex'), beacon_block_hash: BEACON, beacon_block_height: 9, ...fields };
  const message = N.notesMessage(op, { tenant: TENANT, asset_id: ASSET, nonce: data.submission_nonce, beacon_block_hash: BEACON,
    issuance_id: op === 'mint' ? data.issuance_id : data.burn, input_ids: (data.inputs || []).map(i => i.note_id), outputs: data.outputs });
  if (op === 'pay') data.signatures = signers.map(s => sign(s.priv, message));
  if (authorityKey) data.authority_sig = sign(authorityKey.priv, message);
  return { op, data };
}

const build = (release, envelopes, issuances = []) => N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshotOf(release),
  issuances, envelopes, authorityKeys: [authority.pub], beacons }, ctx);
const rejects = (fn, code) => assert.throws(fn, e => N.admissionFailureCode(e) === code);

test('mint: List 1 holds the note, List 2 a per-note holder hash, nothing pairs them', () => {
  const alice = payee('alice'), bob = payee('bob');
  const mint = { issuance_id: sha('mint-1'), asset_id: ASSET, delta: 100, applied: false };
  const minted = build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 100)] }, [], authority)], [mint]);
  assert.deepStrictEqual(minted.applied, [mint.issuance_id]);
  assert.strictEqual(minted.submissions.length, 1);
  assert.strictEqual(minted.participants.length, 1);
  assert.notStrictEqual(minted.participants[0].identity_hash, alice.identity, 'List 2 holds a per-note hash, never the identity');
  const json = JSON.stringify(minted);
  for (const leak of [alice.identity, alice.address.spend_pub, alice.address.holder]) assert.ok(!json.includes(leak));
  const signed = N.signNotesRelease(minted, enclave.privateKey);
  assert.strictEqual(signed.type, 3);
  assert.deepStrictEqual(Object.keys(minted.submissions[0].payload), ['amount', 'kem_ct'], 'the payload is exactly the core NotePayload');
  void bob;
});

test('pay: the spend key and tag move a note; double spends and theft are refused', () => {
  const alice = payee('alice'), bob = payee('bob'), mallory = payee('mallory');
  const mint = { issuance_id: sha('mint-2'), asset_id: ASSET, delta: 100, applied: false };
  const first = output(alice, 100);
  const minted = build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [first] }, [], authority)], [mint]);
  const noteID = minted.submissions[0].submission_id;
  const input = { note_id: noteID, tag: first.tag, address: alice.address };

  const pay = envelope('pay', { inputs: [input], outputs: [output(bob, 30), output(alice, 70)] }, [alice.spend]);
  const paid = build(minted, [pay]);
  assert.strictEqual(paid.submissions.length, 2);
  assert.strictEqual(paid.participants.length, 2);
  assert.ok(!paid.submissions.some(s => s.submission_id === noteID));
  assert.strictEqual(paid.submissions.reduce((t, s) => t + s.payload.amount, 0), 100);
  assert.strictEqual(paid.applied, undefined);

  // Same envelope again against the new records: already published, so no change.
  assert.deepStrictEqual(build(paid, [pay]).submissions, paid.submissions);
  // A second spend of the same note.
  rejects(() => build(paid, [envelope('pay', { inputs: [input], outputs: [output(mallory, 100)] }, [alice.spend])]), 'note_spent');
  // Mallory knows the tag (she could be the payer) but not alice's spend key.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [output(mallory, 100)] }, [mallory.spend])]), 'invalid_spend_signature');
  // Mallory's own address with alice's note: the owner commitment does not match.
  rejects(() => build(minted, [envelope('pay', { inputs: [{ ...input, address: mallory.address }], outputs: [output(mallory, 100)] }, [mallory.spend])]), 'owner_mismatch');
  // Value created from nothing.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [output(bob, 101)] }, [alice.spend])]), 'value_not_conserved');
  // A forged address (not this enclave's signature).
  const forged = { ...output(bob, 100), address: { ...bob.address, kem_pub: crypto.randomBytes(1184).toString('hex') } };
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [forged] }, [alice.spend])]), 'invalid_address');
  // Another tenant's address.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [{ ...output(bob, 100), address: { ...bob.address, tenant: 'vaults' } }] }, [alice.spend])]), 'invalid_address');
  // A stale beacon.
  rejects(() => build(minted, [{ op: 'pay', data: { ...pay.data, beacon_block_height: 8 } }]), 'invalid_or_expired_beacon');
});

test('issuances: mints and burns need a pending issuance and the tenant authority', () => {
  const alice = payee('alice'), bob = payee('bob');
  const mint = { issuance_id: sha('mint-3'), asset_id: ASSET, delta: 50, applied: false };
  const out = output(alice, 50);
  // Not signed by the authority (bob tries to mint to himself).
  rejects(() => build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(bob, 50)] }, [], bob.spend)], [mint]), 'invalid_authority_signature');
  // Wrong total.
  rejects(() => build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 49)] }, [], authority)], [mint]), 'value_not_conserved');
  // Not pending (already applied, or never recorded).
  rejects(() => build(null, [envelope('mint', { issuance_id: sha('nope'), outputs: [out] }, [], authority)], [mint]), 'issuance_not_pending');
  // Applied twice in one batch.
  rejects(() => build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 50)] }, [], authority),
    envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 50)] }, [], authority)], [mint]), 'issuance_not_pending');

  const minted = build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [out] }, [], authority)], [mint]);
  const input = { note_id: minted.submissions[0].submission_id, tag: out.tag, address: alice.address };
  const burn = { issuance_id: sha('burn-1'), asset_id: ASSET, delta: -20, applied: false };
  // A burn without the authority's co-signature.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [output(alice, 30)], burn: burn.issuance_id }, [alice.spend])], [burn]), 'invalid_authority_signature');
  // A mint issuance cannot be used as a burn.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [output(alice, 30)], burn: mint.issuance_id }, [alice.spend], authority)], [{ ...mint }]), 'issuance_not_pending');
  const burned = build(minted, [envelope('pay', { inputs: [input], outputs: [output(alice, 30)], burn: burn.issuance_id }, [alice.spend], authority)], [burn]);
  assert.deepStrictEqual(burned.applied, [burn.issuance_id]);
  assert.strictEqual(burned.submissions[0].payload.amount, 30);
});

test('addresses need the receive-scope enrollment and the spend key', () => {
  const spend = keyPair();
  const identity = sha('person:carol');
  const kem_pub = crypto.randomBytes(1184).toString('hex');
  const proof = sign(spend.priv, Buffer.from(N.addressRequestMessage(TENANT, kem_pub)));
  const wrongScope = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + 'oneway/store/x' + identity).digest());
  assert.throws(() => N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, identity_hash: identity, idv_attestation_sig: wrongScope, proof }, ctx), /enrollment/);
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + N.RECEIVE_SCOPE(TENANT) + identity).digest());
  const otherKem = crypto.randomBytes(1184).toString('hex');
  assert.throws(() => N.issueAddress({ tenant: TENANT, kem_pub: otherKem, spend_pub: spend.pub, identity_hash: identity, idv_attestation_sig: enrollment, proof }, ctx), /device signature/);
  const a = N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, identity_hash: identity, idv_attestation_sig: enrollment, proof }, ctx);
  assert.strictEqual(N.checkAddress(a, TENANT, ctx), identity);
  assert.ok(!JSON.stringify(a).includes(identity), 'the address carries the identity sealed, never in the clear');
});

test('committed asset: commitments on the ledger, openings to the gate, public only at mint and redemption', () => {
  assert.strictEqual(N.amountCommitment('gold', 100, '5'.repeat(64)), 'e28a7ad8cfae73ddbae3205608ab48b5bc9dbf7858739e3925eb3be7beb3245b');
  const alice = payee('alice'), bob = payee('bob');
  const cout = (to, amount) => {
    const o = output(to, amount), k = N.amountKeys(crypto.randomBytes(32));
    return { ...o, blind: k.blind, commitment: N.amountCommitment(ASSET, amount, k.blind), amount_ct: N.maskAmount(amount, k.mask) };
  };
  const cenv = (op, fields, signers = [], authorityKey = null) => {
    const data = { scoping_id: ASSET, submission_nonce: crypto.randomBytes(32).toString('hex'), beacon_block_hash: BEACON, beacon_block_height: 9, ...fields };
    const message = N.notesMessage(op, { tenant: TENANT, asset_id: ASSET, nonce: data.submission_nonce, beacon_block_hash: BEACON,
      issuance_id: op === 'mint' ? data.issuance_id : data.burn, input_ids: (data.inputs || []).map(i => i.note_id), outputs: data.outputs, committed: true });
    if (op === 'pay') data.signatures = signers.map(s => sign(s.priv, message));
    if (authorityKey) data.authority_sig = sign(authorityKey.priv, message);
    return { op, data };
  };
  const cbuild = (release, envelopes, issuances = []) => N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshotOf(release),
    issuances, envelopes, authorityKeys: [authority.pub], beacons, committed: true }, ctx);

  const mint = { issuance_id: sha('cmint'), asset_id: ASSET, delta: 100, applied: false };
  const first = cout(alice, 100);
  const minted = cbuild(null, [cenv('mint', { issuance_id: mint.issuance_id, outputs: [first] }, [], authority)], [mint]);
  assert.deepStrictEqual(Object.keys(minted.submissions[0].payload), ['commitment', 'amount_ct', 'kem_ct']);
  assert.deepStrictEqual(minted.openings, [{ submission_id: minted.submissions[0].submission_id, amount: 100, blind: first.blind }]);
  const forged = cout(alice, 100); forged.commitment = N.amountCommitment(ASSET, 99, forged.blind);
  rejects(() => cbuild(null, [cenv('mint', { issuance_id: mint.issuance_id, outputs: [forged] }, [], authority)], [mint]), 'invalid_opening');

  const noteID = minted.submissions[0].submission_id;
  const input = { note_id: noteID, tag: first.tag, address: alice.address, amount: 100, blind: first.blind };
  // A hidden transfer: no amounts and no openings in the release.
  const toBob = cout(bob, 30), change = cout(alice, 70);
  const paid = cbuild(minted, [cenv('pay', { inputs: [input], outputs: [toBob, change] }, [alice.spend])]);
  assert.strictEqual(paid.openings, undefined);
  assert.ok(!JSON.stringify(paid).includes('"amount"'));
  rejects(() => cbuild(minted, [cenv('pay', { inputs: [{ ...input, amount: 120 }], outputs: [cout(bob, 120)] }, [alice.spend])]), 'invalid_opening');
  rejects(() => cbuild(minted, [cenv('pay', { inputs: [input], outputs: [cout(bob, 31), cout(alice, 70)] }, [alice.spend])]), 'value_not_conserved');

  // Redemption: Bob burns his whole published note; change is refused.
  const bobNote = paid.submissions.find(s => s.payload.commitment === toBob.commitment).submission_id;
  const burn = { issuance_id: sha('cburn'), asset_id: ASSET, delta: -30, applied: false };
  const bobIn = { note_id: bobNote, tag: toBob.tag, address: bob.address, amount: 30, blind: toBob.blind };
  const redeemed = cbuild(paid, [cenv('pay', { inputs: [bobIn], outputs: [], burn: burn.issuance_id }, [bob.spend], authority)], [burn]);
  assert.deepStrictEqual(redeemed.openings, [{ submission_id: bobNote, amount: 30, blind: toBob.blind }]);
  assert.strictEqual(redeemed.submissions.length, 1);
  const partial = { ...burn, delta: -10 };
  rejects(() => cbuild(paid, [cenv('pay', { inputs: [bobIn], outputs: [cout(bob, 20)], burn: burn.issuance_id }, [bob.spend], authority)], [partial]), 'redemption_not_whole');
});
