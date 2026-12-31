const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');
const { recordsRoot } = require('./twoListPublication.cjs');
const N = require('./notesPublication.cjs');
const zk = require('./zkNotes.cjs');

const sha = v => crypto.createHash('sha256').update(v).digest('hex');
const rand = () => crypto.randomBytes(32).toString('hex');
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

// The tenant's member registry: one leaf per registered device, bound to its person's spend point.
let registry = [];
const registryRoot = () => zk.root(registry);

// A person: one wire key W (from the enclave and RA halves), one spend point and receive
// address on every device; each device has its own registered secret.
function person(name) {
  const wire = rand();
  const point = zk.notePoint(wire);
  const identity = sha('person:' + name);
  const kem_pub = crypto.randomBytes(1184).toString('hex'); // the device derives it from W
  const p = { name, wire, point, identity, kem_pub, devices: {} };
  p.address = enroll(p);
  return p;
}
function addDevice(p, label) {
  const secret = rand();
  registry.push(zk.deviceLeaf(secret, p.point));
  p.devices[label] = secret;
  return secret;
}
// An address request from a device's scope key for "<tenant>/notes/receive".
function enroll(p) {
  const scopeKey = keyPair();
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(scopeKey.pub + N.RECEIVE_SCOPE(TENANT) + p.identity).digest());
  return N.issueAddress({ tenant: TENANT, kem_pub: p.kem_pub, spend_pub: scopeKey.pub, spend_point: p.point, identity_hash: p.identity, idv_attestation_sig: enrollment,
    proof: sign(scopeKey.priv, Buffer.from(N.addressRequestMessage(TENANT, p.kem_pub, p.point))) }, ctx);
}

// The chain as the gate reads it: append-only lists, the note tree, root history, nullifiers.
function ledger() {
  return { subs: [], parts: [], tree: [], roots: new Set([zk.root([])]), nullifiers: new Set(), index: new Map() };
}
function snapshotOf(l) {
  const records = JSON.stringify({ contract: 'shynotes-records-v1',
    period: { period_id: ASSET, domain_type: 'shynotes', start_time: 1, status: 'open', created_at: 1 },
    submissions: l.subs, participants: l.parts });
  return { records, records_root: recordsRoot('shynotes', ASSET, records) };
}
// Apply a release as core shynotes does (leaves in transfer and output order).
function publish(l, release) {
  const n = { subs: [...l.subs, ...release.submissions], parts: [...l.parts, ...release.participants], tree: [...l.tree],
    roots: new Set(l.roots), nullifiers: new Set(l.nullifiers), index: new Map(l.index) };
  const byID = new Map(release.submissions.map(s => [s.submission_id, s]));
  for (const t of release.transfers) {
    for (const nf of t.nullifiers || []) n.nullifiers.add(nf);
    for (let i = 0; i < t.outputs; i++) {
      const id = N.noteID(t.beacon_block_hash, t.submission_nonce, i);
      const s = byID.get(id);
      n.index.set(id, n.tree.length);
      n.tree.push(zk.noteLeaf(s.owner_hash, s.payload.commitment));
    }
  }
  n.roots.add(zk.root(n.tree));
  return n;
}

// What a payer makes for an address (tag, blind and mask would come from the KEM's shared
// secret). The envelope carries no amount; the payer keeps the opening in `opened`.
const opened = new WeakMap();
function output(to, amount) {
  const tag = rand();
  const k = N.amountKeys(crypto.randomBytes(32));
  const o = { commitment: zk.noteValue(amount, k.blind), amount_ct: N.maskAmount(amount, k.mask), kem_ct: crypto.randomBytes(1088).toString('base64'),
    owner_hash: N.noteOwner(to.address.spend_point, tag), tag, address: to.address };
  opened.set(o, { amount, blind: k.blind });
  return o;
}
const ids = new WeakMap(); // output -> its note id once enveloped

// spender: {who, device} (omit for a mint); held: the outputs it spends; l: the ledger it proves against.
function envelope(op, fields, { l, spender = null, held = [], authorityKey = null, mint = 0, burn = 0 } = {}) {
  const data = { scoping_id: ASSET, submission_nonce: rand(), beacon_block_hash: BEACON, beacon_block_height: 9, ...fields };
  if (op === 'pay') {
    data.nullifiers ??= held.map(o => zk.noteNullifier(spender.who.wire, o.tag));
    data.notes_root ??= zk.root(l.tree);
    data.registry_root ??= registryRoot();
  }
  const f = { tenant: TENANT, asset_id: ASSET, nonce: data.submission_nonce, beacon_block_hash: BEACON,
    issuance_id: op === 'mint' ? data.issuance_id : data.burn, nullifiers: data.nullifiers || [],
    notes_root: data.notes_root, registry_root: data.registry_root, outputs: data.outputs };
  const device = spender && spender.who.devices[spender.device];
  const sp = spender && { wireKeyHex: spender.who.wire, deviceHex: device, registry,
    registryIndex: Math.max(0, registry.indexOf(zk.deviceLeaf(device, spender.who.point))), notes: l.tree };
  const ins = held.map(o => ({ tagHex: o.tag, amount: opened.get(o).amount, blindHex: opened.get(o).blind, index: l.index.get(ids.get(o)) }));
  const outs = data.outputs.map(o => ({ amount: opened.get(o).amount, blindHex: opened.get(o).blind }));
  data.proof = zk.proveTransfer(sp, ins, outs, mint, burn, N.transferMessage(op, f)).toString('base64');
  if (authorityKey) data.authority_sig = sign(authorityKey.priv, N.notesMessage(op, f));
  data.outputs.forEach((o, i) => ids.set(o, N.noteID(BEACON, data.submission_nonce, i)));
  return { op, data };
}

// A pending mint issuance naming the outputs of the mint envelope that carries it (unless set).
function withMintOutputs(issuances, envelopes) {
  return issuances.map(i => {
    if (!(i.delta > 0) || i.mint_outputs) return i;
    const e = envelopes.find(x => x.op === 'mint' && x.data.issuance_id === i.issuance_id);
    return e ? { ...i, mint_outputs: N.outputsHash(e.data.outputs) } : i;
  });
}

const build = (l, envelopes, issuances = [], regRoots = [registryRoot()]) => N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshotOf(l),
  issuances: withMintOutputs(issuances, envelopes), envelopes, authorityKeys: [authority.pub], beacons,
  chain: { nullifiers: l.nullifiers, notesRoots: l.roots, registryRoots: new Set(regRoots) } }, ctx);
const rejects = (fn, code) => assert.throws(fn, e => N.admissionFailureCode(e) === code);
const minting = (l, issuance, outputs) => envelope('mint', { issuance_id: issuance.issuance_id, outputs }, { l, authorityKey: authority, mint: issuance.delta });
function funded(who, amount) {
  const mint = { issuance_id: rand(), asset_id: ASSET, delta: amount, applied: false };
  const note = output(who, amount);
  const l0 = ledger();
  return { l: publish(l0, build(l0, [minting(l0, mint, [note])], [mint])), note };
}

test('vectors: values, nullifiers and device leaves match the crate and core', () => {
  assert.strictEqual(zk.noteValue(1234, '07'.repeat(32)), 'd55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e');
  assert.strictEqual(zk.noteValue(2 ** 48, '07'.repeat(32)), null);
  assert.strictEqual(zk.noteNullifier('07'.repeat(32), '09'.repeat(32)), '6ea3e36dbd037243e56a5228093be91e9712ce5cc74ee2617c02345aa3a78354');
  assert.strictEqual(zk.deviceLeaf('08'.repeat(32), zk.notePoint('07'.repeat(32))), 'daedea52df36556e5663b238ae34b1123b026f30e449f94740debb0c8ad82574');
  // core shynotes TestTransferVectors
  const outs = [{ owner_hash: sha('o'), commitment: sha('v'), amount_ct: Buffer.alloc(8).toString('base64'), kem_ct: Buffer.alloc(1088).toString('base64') }];
  assert.strictEqual(N.outputsHash(outs), '1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877');
  assert.strictEqual(N.transferMessage('pay', { asset_id: 'usd', nonce: sha('n'), beacon_block_hash: sha('b'), issuance_id: '', nullifiers: [sha('i')],
    notes_root: sha('nr'), registry_root: sha('rr'), outputs: outs }).toString('hex'), '812fc2f2f9efc67a310d7d37e5964294a398729435913abcf1cc2eafec69b6b2');
  assert.strictEqual(N.noteID(sha('b'), sha('n'), 1), '58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b');
});

test('addresses: one per person on every device, from the receive-scope enrollment', () => {
  const carol = person('carol');
  const again = enroll(carol); // another device, another scope key, the same wire key
  assert.strictEqual(N.addressID(again), N.addressID(carol.address), 'the same address on every device');
  assert.strictEqual(N.checkAddress(again, TENANT, ctx), carol.identity);
  assert.ok(!JSON.stringify(carol.address).includes(carol.identity), 'the identity is sealed, never in the clear');
  assert.ok(!('spend_pub' in carol.address), 'the address names no device key');

  const scopeKey = keyPair();
  const proof = sign(scopeKey.priv, Buffer.from(N.addressRequestMessage(TENANT, carol.kem_pub, carol.point)));
  const wrongScope = sign(enclave.privateKey, crypto.createHash('sha256').update(scopeKey.pub + 'oneway/store/x' + carol.identity).digest());
  const base = { tenant: TENANT, kem_pub: carol.kem_pub, spend_pub: scopeKey.pub, spend_point: carol.point, identity_hash: carol.identity, proof };
  assert.throws(() => N.issueAddress({ ...base, idv_attestation_sig: wrongScope }, ctx), /enrollment/);
  const enrollment = sign(enclave.privateKey, crypto.createHash('sha256').update(scopeKey.pub + N.RECEIVE_SCOPE(TENANT) + carol.identity).digest());
  assert.throws(() => N.issueAddress({ ...base, idv_attestation_sig: enrollment, kem_pub: crypto.randomBytes(1184).toString('hex') }, ctx), /device signature/);
  assert.throws(() => N.issueAddress({ ...base, idv_attestation_sig: enrollment, spend_point: zk.notePoint('11'.repeat(32)) }, ctx), /device signature/);
});

test('mint: List 1 holds a hidden note, List 2 a per-note holder hash, nothing pairs them', () => {
  const alice = person('alice');
  const mint = { issuance_id: sha('mint-1'), asset_id: ASSET, delta: 100, applied: false };
  const l = ledger();
  const env = minting(l, mint, [output(alice, 100)]);
  const minted = build(l, [env], [mint]);
  assert.deepStrictEqual(minted.applied, [mint.issuance_id]);
  assert.strictEqual(minted.submissions.length, 1);
  assert.strictEqual(minted.participants.length, 1);
  assert.strictEqual(minted.new_enrollments, 1);
  assert.notStrictEqual(minted.participants[0].identity_hash, alice.identity, 'List 2 holds a per-note hash, never the identity');
  const json = JSON.stringify(minted);
  for (const leak of [alice.identity, alice.address.holder, alice.point, alice.wire, '"amount"', '"blind"']) assert.ok(!json.includes(leak));
  assert.strictEqual(N.signNotesRelease(minted, enclave.privateKey).type, 3);
  assert.deepStrictEqual(Object.keys(minted.submissions[0].payload), ['commitment', 'amount_ct', 'kem_ct'], 'the payload is exactly the core NotePayload');
  assert.deepStrictEqual(minted.transfers, [{ op: 'mint', submission_nonce: env.data.submission_nonce, beacon_block_hash: BEACON, issuance_id: mint.issuance_id, outputs: 1, proof: env.data.proof }]);
  // A mint names no root.
  rejects(() => build(l, [{ op: 'mint', data: { ...env.data, notes_root: zk.root([]) } }], [mint]), 'invalid_envelope');
});

test('pay: nullifiers and roots, never input ids; any registered device of the person spends', () => {
  registry = [];
  const alice = person('alice'), bob = person('bob'), mallory = person('mallory');
  addDevice(alice, 'phone'); addDevice(alice, 'laptop'); addDevice(bob, 'phone'); addDevice(mallory, 'phone');
  const { l, note } = funded(alice, 100);
  const fromPhone = { who: alice, device: 'phone' };
  const fromLaptop = { who: alice, device: 'laptop' };

  const pay = envelope('pay', { outputs: [output(bob, 30), output(alice, 70)] }, { l, spender: fromPhone, held: [note] });
  const paid = build(l, [pay]);
  assert.strictEqual(paid.submissions.length, 2, 'only the new notes are listed');
  assert.strictEqual(paid.participants.length, 2);
  assert.strictEqual(paid.new_enrollments, 2);
  assert.strictEqual(paid.applied, undefined);
  assert.deepStrictEqual(paid.transfers, [{ op: 'pay', submission_nonce: pay.data.submission_nonce, beacon_block_hash: BEACON,
    nullifiers: [zk.noteNullifier(alice.wire, note.tag)], notes_root: zk.root(l.tree), registry_root: registryRoot(), outputs: 2, proof: pay.data.proof }]);
  const json = JSON.stringify(paid);
  for (const leak of [ids.get(note), note.owner_hash, note.tag, alice.point, alice.wire, alice.devices.phone, '"amount"']) assert.ok(!json.includes(leak), 'no spend graph: ' + leak.slice(0, 8));

  const l2 = publish(l, paid);
  assert.strictEqual(l2.subs.length, 3, 'append-only: the spent note stays listed');
  // The same envelope again: nothing new to publish.
  assert.throws(() => build(l2, [pay]), /Nothing to publish/);
  // A second spend of the same note, from the other device.
  rejects(() => build(l2, [envelope('pay', { outputs: [output(mallory, 100)] }, { l: l2, spender: fromLaptop, held: [note] })]), 'note_spent');
  // The same note twice in one batch.
  rejects(() => build(l, [pay, envelope('pay', { outputs: [output(bob, 100)] }, { l, spender: fromLaptop, held: [note] })]), 'note_spent');
  // The laptop spends the change note: a person's notes are not tied to one device.
  const change = pay.data.outputs[1];
  assert.strictEqual(build(l2, [envelope('pay', { outputs: [output(bob, 70)] }, { l: l2, spender: fromLaptop, held: [change] })]).submissions.length, 1);

  // Mallory knows the tag (she could be the payer) but not alice's wire key: no proof exists.
  assert.throws(() => envelope('pay', { outputs: [output(mallory, 100)], nullifiers: [zk.noteNullifier(alice.wire, note.tag)] },
    { l, spender: { who: mallory, device: 'phone' }, held: [note] }), /invalid transfer/);
  // The proof fixes nullifiers and outputs: the gate can't swap either.
  const swapped = structuredClone(pay); swapped.data.nullifiers = [rand()];
  rejects(() => build(l, [swapped]), 'invalid_transfer_proof');
  const redirected = structuredClone(pay); redirected.data.outputs[0] = output(mallory, 30);
  rejects(() => build(l, [redirected]), 'invalid_transfer_proof');
  // Value from nothing has no proof; honest values can't carry inflated commitments.
  assert.throws(() => envelope('pay', { outputs: [output(bob, 101)] }, { l, spender: fromPhone, held: [note] }), /invalid transfer/);
  const inflated = structuredClone(pay);
  inflated.data.outputs[0].commitment = zk.noteValue(31, opened.get(pay.data.outputs[0]).blind);
  rejects(() => build(l, [inflated]), 'invalid_transfer_proof');
  // A notes root the chain never held, a registry root that isn't current.
  rejects(() => build(l, [{ op: 'pay', data: { ...pay.data, notes_root: rand() } }]), 'stale_notes_root');
  rejects(() => build(l, [pay], [], [rand()]), 'device_not_registered');
  // A forged address (not this enclave's signature), another tenant's address.
  const forged = output(bob, 100); forged.address = { ...bob.address, kem_pub: crypto.randomBytes(1184).toString('hex') };
  rejects(() => build(l, [envelope('pay', { outputs: [forged] }, { l, spender: fromPhone, held: [note] })]), 'invalid_address');
  const other = output(bob, 100); other.address = { ...bob.address, tenant: 'vaults' };
  rejects(() => build(l, [envelope('pay', { outputs: [other] }, { l, spender: fromPhone, held: [note] })]), 'invalid_address');
  // A stale beacon; a pay with no nullifiers; no recover op.
  rejects(() => build(l, [{ op: 'pay', data: { ...pay.data, beacon_block_height: 8 } }]), 'invalid_or_expired_beacon');
  rejects(() => build(l, [{ op: 'pay', data: { ...pay.data, nullifiers: [] } }]), 'invalid_envelope');
  rejects(() => build(l, [{ op: 'recover', data: { ...pay.data } }]), 'invalid_envelope');
});

test('suspension: a device removed from the registry cannot spend; the person\'s other devices still can', () => {
  registry = [];
  const dana = person('dana'), erin = person('erin');
  addDevice(dana, 'phone'); addDevice(dana, 'laptop'); addDevice(erin, 'phone');
  const { l, note } = funded(dana, 40);
  const before = registryRoot();
  const stale = envelope('pay', { outputs: [output(erin, 40)] }, { l, spender: { who: dana, device: 'phone' }, held: [note] });
  // Suspend the phone: its leaf leaves the registry and earlier roots stop counting.
  registry = registry.filter(leaf => leaf !== zk.deviceLeaf(dana.devices.phone, dana.point));
  assert.notStrictEqual(registryRoot(), before);
  rejects(() => build(l, [stale]), 'device_not_registered');
  // No proof exists for the phone under the current registry.
  assert.throws(() => envelope('pay', { outputs: [output(erin, 40)] }, { l, spender: { who: dana, device: 'phone' }, held: [note] }), /invalid transfer/);
  // The laptop spends the same note.
  const fromLaptop = envelope('pay', { outputs: [output(erin, 40)] }, { l, spender: { who: dana, device: 'laptop' }, held: [note] });
  assert.strictEqual(build(l, [fromLaptop]).submissions.length, 1);
});

test('issuances: mints and burns need a pending issuance, the tenant authority and a proof over the public amount', () => {
  registry = [];
  const alice = person('alice'), bob = person('bob');
  addDevice(alice, 'phone');
  const l0 = ledger();
  const mint = { issuance_id: sha('mint-3'), asset_id: ASSET, delta: 50, applied: false };
  const out = output(alice, 50);
  // Not signed by the authority (bob tries to mint to himself).
  rejects(() => build(l0, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(bob, 50)] }, { l: l0, authorityKey: keyPair(), mint: 50 })], [mint]), 'invalid_authority_signature');
  // Hidden outputs that don't total the issuance have no proof; a proof for another delta is refused.
  assert.throws(() => envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 49)] }, { l: l0, authorityKey: authority, mint: 50 }), /invalid transfer/);
  rejects(() => build(l0, [envelope('mint', { issuance_id: mint.issuance_id, outputs: [output(alice, 49)] }, { l: l0, authorityKey: authority, mint: 49 })], [mint]), 'invalid_transfer_proof');
  // Not pending (never recorded), or applied twice in one batch.
  rejects(() => build(l0, [envelope('mint', { issuance_id: sha('nope'), outputs: [out] }, { l: l0, authorityKey: authority, mint: 50 })], [mint]), 'issuance_not_pending');
  rejects(() => build(l0, [minting(l0, mint, [output(alice, 50)]), minting(l0, mint, [output(alice, 50)])], [mint]), 'issuance_not_pending');
  // A mint placed anywhere but the notes its issuance names.
  rejects(() => build(l0, [minting(l0, mint, [output(bob, 50)])], [{ ...mint, mint_outputs: N.outputsHash([out]) }]), 'issuance_not_pending');

  const l = publish(l0, build(l0, [minting(l0, mint, [out])], [mint]));
  const burn = { issuance_id: sha('burn-1'), asset_id: ASSET, delta: -20, applied: false };
  const burning = (key, id, b = 20) => envelope('pay', { outputs: [output(alice, 50 - b)], burn: id }, { l, spender: { who: alice, device: 'phone' }, held: [out], authorityKey: key, burn: b });
  // A burn without the authority's co-signature.
  rejects(() => build(l, [burning(null, burn.issuance_id)], [burn]), 'invalid_authority_signature');
  // A mint issuance cannot be used as a burn.
  rejects(() => build(l, [burning(authority, mint.issuance_id)], [{ ...mint }]), 'issuance_not_pending');
  const burned = build(l, [burning(authority, burn.issuance_id)], [burn]);
  assert.deepStrictEqual(burned.applied, [burn.issuance_id]);
  assert.strictEqual(burned.submissions.length, 1);
  // A whole redemption leaves a zero-value change note (every transfer has an output).
  const whole = { ...burn, issuance_id: sha('burn-2'), delta: -50 };
  assert.strictEqual(build(l, [burning(authority, whole.issuance_id, 50)], [whole]).submissions.length, 1);
});

test('a release carries at most six transfers', () => {
  const alice = person('alice');
  const l = ledger();
  const mints = Array.from({ length: 7 }, (_, i) => ({ issuance_id: sha('m' + i), asset_id: ASSET, delta: 1, applied: false }));
  const envs = mints.map(m => minting(l, m, [output(alice, 1)]));
  rejects(() => build(l, envs, mints), 'too_many_transfers');
  assert.strictEqual(build(l, envs.slice(0, 6), mints).transfers.length, 6);
});

test('wire key halves: the enclave half is fixed per person and tenant; the RA ticket names a pseudonym', () => {
  const who = sha('person:frank');
  const half = N.wireHalf(ctx.keys, TENANT, who);
  assert.match(half, /^[0-9a-f]{64}$/);
  assert.strictEqual(N.wireHalf(ctx.keys, TENANT, who), half, 'the same half on every sign-in');
  assert.notStrictEqual(N.wireHalf(ctx.keys, 'vaults', who), half, 'another tenant, another half');
  assert.notStrictEqual(N.wireHalf(ctx.keys, TENANT, sha('person:gail')), half);
  assert.notStrictEqual(N.wireHalf(N.notesKeys(crypto.randomBytes(32)), TENANT, who), half, 'only this enclave derives it');
  assert.throws(() => N.wireHalf(ctx.keys, TENANT, 'nope'), /person/);
  assert.strictEqual(N.WIRE_SCOPE(TENANT), 'oneway/notes/wire');
  assert.strictEqual(N.splitKeyScope(TENANT, 'oneway/notes/wire'), 'oneway/notes/wire');
  assert.strictEqual(N.splitKeyScope(TENANT, 'oneway/store/vault-1/seal'), 'oneway/store/vault-1/seal');
  assert.strictEqual(N.splitKeyScope(TENANT, 'oneway/mail/seal'), 'oneway/mail/seal', 'a mail account\'s owner key');
  assert.strictEqual(N.splitKeyScope(TENANT, 'other/mail/seal'), null, 'only its own tenant\'s mail');
  for (const bad of ['oneway/store/vault-1', 'other/store/vault-1/seal', 'oneway/store//seal', 'oneway/store/a/b c/seal', 'oneway/voting/p/seal', undefined])
    assert.strictEqual(N.splitKeyScope(TENANT, bad), null, String(bad));

  const kem = crypto.randomBytes(1184).toString('hex');
  const t = N.wireTicket(ctx.keys, TENANT, who, kem, enclave.privateKey, 1000);
  assert.strictEqual(t.contract, 'shynotes-wire-ticket-v1');
  assert.strictEqual(t.expires_at, 1000 + N.WIRE_TICKET_TTL_S);
  assert.notStrictEqual(t.person, who, 'the RA never sees the identity hash');
  assert.strictEqual(N.wireTicket(ctx.keys, TENANT, who, kem, enclave.privateKey, 1000).person, t.person, 'a stable pseudonym, so the RA half is stable');
  assert.ok(!JSON.stringify(t).includes(half), 'the ticket carries no enclave half');
  assert.ok(pq.verify(enclave.publicKey, N.ticketMessage(t), t.sig));
  assert.ok(!pq.verify(enclave.publicKey, N.ticketMessage({ ...t, kem_pub: crypto.randomBytes(1184).toString('hex') }), t.sig), 'the ticket fixes the seal key');
  assert.throws(() => N.wireTicket(ctx.keys, TENANT, who, 'ab', enclave.privateKey), /receive key/);
});

test('a dedicated ledger declares its split-key tenant and provider (Thumbprint: didit)', () => {
  assert.deepStrictEqual(N.dedicatedManifest('thumbprint', 'thumbprint'), { identity: { provider: 'didit' } });
  assert.strictEqual(N.dedicatedManifest('thumbprint', 'oneway'), null);
  assert.strictEqual(N.dedicatedManifest('community', 'thumbprint'), null);
  assert.strictEqual(N.dedicatedManifest('__proto__', 'thumbprint'), null);
  assert.strictEqual(N.splitKeyScope('thumbprint', 'thumbprint/store/solicitations/seal'), 'thumbprint/store/solicitations/seal');
});
