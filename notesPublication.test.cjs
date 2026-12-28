const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');
const { recordsRoot } = require('./twoListPublication.cjs');
const N = require('./notesPublication.cjs');
const zk = require('./zkNotes.cjs');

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
  const secret = crypto.randomBytes(32).toString('hex'); // the device's spend secret
  const spend_point = zk.notePoint(secret);
  const identity = sha('person:' + name);
  const kem_pub = crypto.randomBytes(1184).toString('hex');
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + N.RECEIVE_SCOPE(TENANT) + identity).digest());
  const address = N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, spend_point, identity_hash: identity, idv_attestation_sig: enrollment,
    proof: sign(spend.priv, Buffer.from(N.addressRequestMessage(TENANT, kem_pub, spend_point))) }, ctx);
  return { spend, secret, identity, address };
}

// What a payer makes for an address (tag, blind and mask would come from the
// KEM's shared secret). The envelope carries no amount; the payer keeps the
// opening (amount, blind) to prove with, here in `opened`.
const opened = new WeakMap();
function output(to, amount) {
  const tag = crypto.randomBytes(32).toString('hex');
  const k = N.amountKeys(crypto.randomBytes(32));
  const o = { commitment: zk.noteValue(amount, k.blind), amount_ct: N.maskAmount(amount, k.mask), kem_ct: crypto.randomBytes(1088).toString('base64'),
    owner_hash: N.noteOwner(to.address.spend_point, tag), tag, address: to.address };
  opened.set(o, { amount, blind: k.blind });
  return o;
}

// signers: each input's payee (its spend secret); held: each input's output
// object as minted (its opening). mint/burn: the public amounts.
function envelope(op, fields, { signers = [], held = [], authorityKey = null, mint = 0, burn = 0 } = {}) {
  const data = { scoping_id: ASSET, submission_nonce: crypto.randomBytes(32).toString('hex'), beacon_block_hash: BEACON, beacon_block_height: 9, ...fields };
  const f = { tenant: TENANT, asset_id: ASSET, nonce: data.submission_nonce, beacon_block_hash: BEACON,
    issuance_id: op === 'mint' ? data.issuance_id : data.burn, input_ids: (data.inputs || []).map(i => i.note_id), outputs: data.outputs };
  const ins = (data.inputs || []).map((i, k) => ({ secretHex: signers[k].secret, tagHex: i.tag, amount: opened.get(held[k]).amount, blindHex: opened.get(held[k]).blind }));
  const outs = data.outputs.map(o => ({ amount: opened.get(o).amount, blindHex: opened.get(o).blind }));
  data.proof = zk.proveTransfer(ins, outs, mint, burn, N.transferMessage(op, f)).toString('base64');
  if (authorityKey) data.authority_sig = sign(authorityKey.priv, N.notesMessage(op, f));
  return { op, data };
}

// A pending mint issuance as the tenant authority records it: naming the
// outputs of the mint envelope that carries it (unless the test set its own).
function withMintOutputs(issuances, envelopes) {
  return issuances.map(i => {
    if (!(i.delta > 0) || i.mint_outputs) return i;
    const e = envelopes.find(x => x.op === 'mint' && x.data.issuance_id === i.issuance_id);
    return e ? { ...i, mint_outputs: N.outputsHash(e.data.outputs) } : i;
  });
}

const build = (release, envelopes, issuances = []) => N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshotOf(release),
  issuances: withMintOutputs(issuances, envelopes), envelopes, authorityKeys: [authority.pub], beacons }, ctx);
const rejects = (fn, code) => assert.throws(fn, e => N.admissionFailureCode(e) === code);
const minting = (issuance, outputs) => envelope('mint', { issuance_id: issuance.issuance_id, outputs }, { authorityKey: authority, mint: issuance.delta });

test('vectors: value commitments match the crate and core', () => {
  assert.strictEqual(zk.noteValue(1234, '07'.repeat(32)), 'd55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e');
  assert.strictEqual(zk.noteValue(2 ** 48, '07'.repeat(32)), null);
});

test('mint: List 1 holds a hidden note, List 2 a per-note holder hash, nothing pairs them', () => {
  const alice = payee('alice');
  const mint = { issuance_id: sha('mint-1'), asset_id: ASSET, delta: 100, applied: false };
  const env = minting(mint, [output(alice, 100)]);
  const minted = build(null, [env], [mint]);
  assert.deepStrictEqual(minted.applied, [mint.issuance_id]);
  assert.strictEqual(minted.submissions.length, 1);
  assert.strictEqual(minted.participants.length, 1);
  assert.notStrictEqual(minted.participants[0].identity_hash, alice.identity, 'List 2 holds a per-note hash, never the identity');
  const json = JSON.stringify(minted);
  for (const leak of [alice.identity, alice.address.spend_pub, alice.address.holder, '"amount"', '"blind"']) assert.ok(!json.includes(leak));
  assert.strictEqual(N.signNotesRelease(minted, enclave.privateKey).type, 3);
  assert.deepStrictEqual(Object.keys(minted.submissions[0].payload), ['commitment', 'amount_ct', 'kem_ct'], 'the payload is exactly the core NotePayload');
  assert.deepStrictEqual(minted.transfers, [{ op: 'mint', submission_nonce: env.data.submission_nonce, beacon_block_hash: BEACON, issuance_id: mint.issuance_id, outputs: 1, proof: env.data.proof }]);
  assert.ok(!JSON.stringify(env).includes('"amount"'), 'the envelope carries no amount either');
});

test('pay: hidden amounts move by one transfer proof; double spends, theft and inflation are refused', () => {
  const alice = payee('alice'), bob = payee('bob'), mallory = payee('mallory');
  const mint = { issuance_id: sha('mint-2'), asset_id: ASSET, delta: 100, applied: false };
  const first = output(alice, 100);
  const minted = build(null, [minting(mint, [first])], [mint]);
  const noteID = minted.submissions[0].submission_id;
  const input = { note_id: noteID, tag: first.tag, address: alice.address };
  const as = (signer) => ({ signers: [signer], held: [first] });

  const pay = envelope('pay', { inputs: [input], outputs: [output(bob, 30), output(alice, 70)] }, as(alice));
  const paid = build(minted, [pay]);
  assert.strictEqual(paid.submissions.length, 2);
  assert.strictEqual(paid.participants.length, 2);
  assert.ok(!paid.submissions.some(s => s.submission_id === noteID));
  assert.ok(!JSON.stringify(paid).includes('"amount"'));
  assert.strictEqual(paid.applied, undefined);
  assert.deepStrictEqual(paid.transfers, [{ op: 'pay', submission_nonce: pay.data.submission_nonce, beacon_block_hash: BEACON, inputs: [noteID], outputs: 2, proof: pay.data.proof }]);
  for (const leak of [alice.address.spend_pub, alice.address.spend_point, alice.secret]) assert.ok(!JSON.stringify(paid).includes(leak));

  // Same envelope again against the new records: already published, so no change.
  assert.deepStrictEqual(build(paid, [pay]).submissions, paid.submissions);
  // A second spend of the same note.
  rejects(() => build(paid, [envelope('pay', { inputs: [input], outputs: [output(mallory, 100)] }, as(alice))]), 'note_spent');
  // Mallory knows the point and the tag (she could be the payer) but not alice's spend secret.
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [output(mallory, 100)] }, as(mallory))]), 'invalid_transfer_proof');
  // The proof fixes the outputs: the gate can't redirect them.
  const redirected = structuredClone(pay);
  redirected.data.outputs[0] = output(mallory, 30);
  rejects(() => build(minted, [redirected]), 'invalid_transfer_proof');
  // Value created from nothing has no proof; a proof for honest values can't carry inflated commitments.
  assert.throws(() => envelope('pay', { inputs: [input], outputs: [output(bob, 101)] }, as(alice)), /invalid transfer/);
  const inflated = structuredClone(pay);
  inflated.data.outputs[0].commitment = zk.noteValue(31, opened.get(pay.data.outputs[0]).blind);
  rejects(() => build(minted, [inflated]), 'invalid_transfer_proof');
  // Mallory's own address with alice's note: the owner commitment does not match.
  rejects(() => build(minted, [envelope('pay', { inputs: [{ ...input, address: mallory.address }], outputs: [output(alice, 100)] }, as(alice))]), 'owner_mismatch');
  // A forged address (not this enclave's signature).
  const forged = output(bob, 100); forged.address = { ...bob.address, kem_pub: crypto.randomBytes(1184).toString('hex') };
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [forged] }, as(alice))]), 'invalid_address');
  // Another tenant's address.
  const other = output(bob, 100); other.address = { ...bob.address, tenant: 'vaults' };
  rejects(() => build(minted, [envelope('pay', { inputs: [input], outputs: [other] }, as(alice))]), 'invalid_address');
  // A stale beacon.
  rejects(() => build(minted, [{ op: 'pay', data: { ...pay.data, beacon_block_height: 8 } }]), 'invalid_or_expired_beacon');
  // No outputs, or no recover op.
  rejects(() => build(minted, [{ op: 'recover', data: { ...pay.data } }]), 'invalid_envelope');
});

test('issuances: mints and burns need a pending issuance, the tenant authority and a proof over the public amount', () => {
  const alice = payee('alice'), bob = payee('bob');
  const mint = { issuance_id: sha('mint-3'), asset_id: ASSET, delta: 50, applied: false };
  const out = output(alice, 50);
  // Not signed by the authority (bob tries to mint to himself).
  rejects(() => build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(bob, 50)] }, { authorityKey: bob.spend, mint: 50 })], [mint]), 'invalid_authority_signature');
  // Hidden outputs that don't total the issuance have no proof; a proof for another delta is refused.
  assert.throws(() => envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 49)] }, { authorityKey: authority, mint: 50 }), /invalid transfer/);
  rejects(() => build(null, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 49)] }, { authorityKey: authority, mint: 49 })], [mint]), 'invalid_transfer_proof');
  // Not pending (never recorded), or applied twice in one batch.
  rejects(() => build(null, [envelope('mint', { issuance_id: sha('nope'), outputs: [out] }, { authorityKey: authority, mint: 50 })], [mint]), 'issuance_not_pending');
  rejects(() => build(null, [minting(mint, [output(alice, 50)]), minting(mint, [output(alice, 50)])], [mint]), 'issuance_not_pending');
  // A mint placed anywhere but the notes its issuance names.
  rejects(() => build(null, [minting(mint, [output(bob, 50)])], [{ ...mint, mint_outputs: N.outputsHash([out]) }]), 'issuance_not_pending');

  const minted = build(null, [minting(mint, [out])], [mint]);
  const input = { note_id: minted.submissions[0].submission_id, tag: out.tag, address: alice.address };
  const burn = { issuance_id: sha('burn-1'), asset_id: ASSET, delta: -20, applied: false };
  const burning = (key, id, b = 20) => envelope('pay', { inputs: [input], outputs: [output(alice, 30)], burn: id }, { signers: [alice], held: [out], authorityKey: key, burn: b });
  // A burn without the authority's co-signature.
  rejects(() => build(minted, [burning(null, burn.issuance_id)], [burn]), 'invalid_authority_signature');
  // A mint issuance cannot be used as a burn.
  rejects(() => build(minted, [burning(authority, mint.issuance_id)], [{ ...mint }]), 'issuance_not_pending');
  const burned = build(minted, [burning(authority, burn.issuance_id)], [burn]);
  assert.deepStrictEqual(burned.applied, [burn.issuance_id]);
  assert.strictEqual(burned.submissions.length, 1);
  // A whole redemption leaves a zero-value change note (every transfer has an output).
  const whole = { ...burn, issuance_id: sha('burn-2'), delta: -50 };
  const all = envelope('pay', { inputs: [input], outputs: [output(alice, 0)], burn: whole.issuance_id }, { signers: [alice], held: [out], authorityKey: authority, burn: 50 });
  assert.strictEqual(build(minted, [all], [whole]).submissions.length, 1);
});

test('a release carries at most six transfers', () => {
  const alice = payee('alice');
  const mints = Array.from({ length: 7 }, (_, i) => ({ issuance_id: sha('m' + i), asset_id: ASSET, delta: 1, applied: false }));
  const envs = mints.map(m => minting(m, [output(alice, 1)]));
  rejects(() => build(null, envs, mints), 'too_many_transfers');
  assert.strictEqual(build(null, envs.slice(0, 6), mints).transfers.length, 6);
});
test('addresses need the receive-scope enrollment and the device key over the receive key and spend point', () => {
  const spend = keyPair();
  const spend_point = zk.notePoint(crypto.randomBytes(32).toString('hex'));
  const identity = sha('person:carol');
  const kem_pub = crypto.randomBytes(1184).toString('hex');
  const proof = sign(spend.priv, Buffer.from(N.addressRequestMessage(TENANT, kem_pub, spend_point)));
  const wrongScope = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + 'oneway/store/x' + identity).digest());
  assert.throws(() => N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, spend_point, identity_hash: identity, idv_attestation_sig: wrongScope, proof }, ctx), /enrollment/);
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(spend.pub + N.RECEIVE_SCOPE(TENANT) + identity).digest());
  const otherKem = crypto.randomBytes(1184).toString('hex');
  assert.throws(() => N.issueAddress({ tenant: TENANT, kem_pub: otherKem, spend_pub: spend.pub, spend_point, identity_hash: identity, idv_attestation_sig: enrollment, proof }, ctx), /device signature/);
  // Another spend point than the device chose.
  assert.throws(() => N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, spend_point: zk.notePoint('11'.repeat(32)), identity_hash: identity, idv_attestation_sig: enrollment, proof }, ctx), /device signature/);
  const a = N.issueAddress({ tenant: TENANT, kem_pub, spend_pub: spend.pub, spend_point, identity_hash: identity, idv_attestation_sig: enrollment, proof }, ctx);
  assert.strictEqual(N.checkAddress(a, TENANT, ctx), identity);
  assert.ok(!JSON.stringify(a).includes(identity), 'the address carries the identity sealed, never in the clear');
});

