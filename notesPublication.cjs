// The admission gate for wire notes (core domain/state/shynotes): money as
// two lists. Each note is a List 1 entry {amount, kem_ct} under a one-time
// owner commitment; each note has one List 2 entry, a holder hash this gate
// derives privately, so the ledger never pairs a holder with a note and the
// lists stay the same length.
//
// Payer initiated. The payee holds one reusable receive address, issued here
// from an enrollment for "<tenant>/notes/receive":
//   {tenant, kem_pub (ML-KEM-768), spend_pub (ML-DSA-65 device key),
//    spend_point, holder, sig}
// spend_point = Poseidon2(s || 3) for the device's spend secret s (never sent);
// holder is the payee's identity_hash sealed to this enclave (AES-256-GCM), so
// payers and relays carry it without reading it; sig is the enclave's.
// The payer encapsulates to kem_pub, derives tag = sha256("shynotes-tag-v1\0"
// || shared secret), and writes owner_hash = Poseidon2(spend_point || tag) and
// the ciphertext into the note; the payee finds its notes by trial
// decapsulation. The payer knows the point and the tag but not s, so cannot
// spend what it paid.
//
// Every amount is hidden. A note on the ledger is {commitment, amount_ct,
// kem_ct}: commitment = Poseidon2(amount limbs, blind) (zkNotes.noteValue),
// amount_ct the amount masked under the KEM shared secret (amountKeys), so
// only payer and payee read it. Mint and burn amounts are public (the
// issuance says how much), so supply stays public and exact.
//
// Two envelopes, each against one asset's records (scoping_id = asset id;
// submission_nonce and beacon_block_hash/height as every two-list envelope):
//   pay   inputs [{note_id, tag, address}] (1 to 8), outputs [{commitment,
//         amount_ct, kem_ct, owner_hash, tag, address}] (1 to 8) and one
//         zero-knowledge transfer proof (core zk/membership notes.rs) that the
//         payer holds every input's spend secret and that the hidden values
//         balance: inputs = outputs + burn. `burn` names a pending burn
//         issuance, co-signed by the tenant authority (a redemption it settles).
//   mint  a pending issuance's delta placed into outputs, signed by a tenant
//         authority key, with the issuer's transfer proof that the outputs'
//         hidden values total the delta; the issuance on chain names the
//         outputs' hash (mint_outputs), so this gate can't place it anywhere else.
// The release names the issuances it applies (`applied`) and carries one
// `transfers` entry per pay and mint; the chain verifies each proof itself,
// that spent ids never return and that notes never change. This gate checks
// the same proofs first (the same wasm), and never sees an amount.
//
// No recovery op: a person's devices share the notes keys (device link), and a
// lost unlocked device is a separate, new-account matter, not a spend path.
//
// Residual (same as shystore's gate): the relay that forwards an envelope sees
// the note ids an address spends; the ledger does not. This gate sees which
// address each note goes to (for List 2), never how much.
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');
const { recordsRoot } = require('./twoListPublication.cjs');
const zk = require('./zkNotes.cjs');

const DOMAIN = 'shynotes';
const TX_RELEASE = 3;
const KEM_PUB_BYTES = 1184;
const KEM_CT_BYTES = 1088;
const ASSET_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_RELEASE_TRANSFERS = 6; // core shynotes.MaxReleaseTransfers: ~65 KB per proof
const RECEIVE_SCOPE = tenant => `${tenant}/notes/receive`;

const hex32 = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const sha256 = v => crypto.createHash('sha256').update(v).digest('hex');
const fail = message => { throw new Error(message); };

function canonicalBase64(value, bytes) {
  if (typeof value !== 'string') return false;
  const raw = Buffer.from(value, 'base64');
  return raw.length === bytes && raw.toString('base64') === value;
}

// Keys from the enclave's root seed (HKDF input only; pqKey.cjs).
function notesKeys(rootSeed) {
  const derive = label => Buffer.from(crypto.hkdfSync('sha256', rootSeed, Buffer.alloc(0), Buffer.from(label, 'utf8'), 32));
  return { seal: derive('shynotes-holder-seal-v1'), hash: derive('shynotes-holder-hash-v1') };
}

// Poseidon2(spend point || tag), as the chain's spend proof sees it.
function noteOwner(spendPoint, tag) {
  return zk.noteOwner(spendPoint, tag);
}

function addressMessage(a) {
  return Buffer.from(sha256(`shynotes-address-v2\0${a.tenant}\0${a.kem_pub}\0${a.spend_pub}\0${a.spend_point}\0${a.holder}`), 'hex');
}
const addressID = a => addressMessage(a).toString('hex');

// What the device key signs to ask for an address with this receive key and spend point.
function addressRequestMessage(tenant, kemPub, spendPoint) {
  return `shynotes-address-request-v2:${tenant}:${kemPub}:${spendPoint}`;
}

function sealHolder(keys, tenant, identityHash) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', keys.seal, iv);
  c.setAAD(Buffer.from('shynotes-holder-v1:' + tenant));
  const body = Buffer.concat([c.update(Buffer.from(identityHash, 'hex')), c.final()]);
  return Buffer.concat([iv, body, c.getAuthTag()]).toString('base64');
}

function openHolder(keys, tenant, holder) {
  const raw = Buffer.from(String(holder || ''), 'base64');
  if (raw.length !== 12 + 32 + 16) fail('Invalid receive address');
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', keys.seal, raw.subarray(0, 12));
    d.setAAD(Buffer.from('shynotes-holder-v1:' + tenant));
    d.setAuthTag(raw.subarray(44));
    return Buffer.concat([d.update(raw.subarray(12, 44)), d.final()]).toString('hex');
  } catch { return fail('Invalid receive address'); }
}

// Issue a receive address from an enrollment for "<tenant>/notes/receive"
// (this enclave's idv_attestation_sig over sha256(spend_pub || scope ||
// identity_hash)) and the device key's proof that it chose this receive key
// and spend point.
function issueAddress({ tenant, kem_pub, spend_pub, spend_point, identity_hash, idv_attestation_sig, proof }, { keys, publicKey, privateKey }) {
  if (typeof kem_pub !== 'string' || !/^[0-9a-f]+$/.test(kem_pub) || kem_pub.length !== KEM_PUB_BYTES * 2) fail('Invalid receive key');
  if (!hex32(spend_point) || zk.noteOwner(spend_point, '00'.repeat(32)) === null) fail('Invalid spend point');
  if (!pq.PUB_HEX.test(spend_pub || '') || !hex32(identity_hash)) fail('Invalid enrollment identity or device key');
  const enrollment = crypto.createHash('sha256').update(spend_pub + RECEIVE_SCOPE(tenant) + identity_hash).digest();
  if (!pq.verify(publicKey, enrollment, idv_attestation_sig)) fail('Invalid enrollment authority signature');
  if (!pq.verify(pq.publicKeyFromHex(spend_pub), addressRequestMessage(tenant, kem_pub, spend_point), proof)) fail('Invalid device signature');
  const address = { tenant, kem_pub, spend_pub, spend_point, holder: sealHolder(keys, tenant, identity_hash) };
  return { ...address, sig: crypto.sign(null, addressMessage(address), privateKey).toString('base64') };
}

// A receive address this enclave issued for this tenant -> the holder's identity_hash.
function checkAddress(address, tenant, ctx) {
  const a = address || {};
  if (a.tenant !== tenant || !pq.PUB_HEX.test(a.spend_pub || '') || !hex32(a.spend_point) || typeof a.kem_pub !== 'string' || a.kem_pub.length !== KEM_PUB_BYTES * 2) fail('Invalid receive address');
  if (!pq.verify(ctx.publicKey, addressMessage(a), a.sig)) fail('Invalid receive address');
  return openHolder(ctx.keys, tenant, a.holder);
}

function holderHash(keys, tenant, asset, identityHash, noteID) {
  return crypto.createHmac('sha256', keys.hash).update(`${identityHash}\0${tenant}\0${asset}\0${noteID}`).digest('hex');
}

// What a transfer fixes about its outputs (core shynotes.OutputsHash; the
// chain recomputes it from the published notes).
function outputsHash(outputs) {
  return sha256(outputs.map(o => `${o.owner_hash}:${o.commitment}:${o.amount_ct}:${sha256(String(o.kem_ct))}`).join('\n'));
}

// What payer and payee derive from the KEM shared secret: the value
// commitment's blind (zkNotes.noteValue) and the mask over the 8-byte amount.
function amountKeys(sharedSecret) {
  const ss = Buffer.from(sharedSecret);
  return { blind: sha256(Buffer.concat([Buffer.from('shynotes-blind-v1\0'), ss])),
    mask: crypto.createHash('sha256').update(Buffer.concat([Buffer.from('shynotes-amount-mask-v1\0'), ss])).digest().subarray(0, 8) };
}
function maskAmount(amount, mask) {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(amount));
  for (let i = 0; i < 8; i++) b[i] ^= mask[i];
  return b.toString('base64');
}

// What a transfer's proof is bound to (core shynotes.TransferMessage; op pay or mint).
function transferMessage(op, { asset_id, nonce, beacon_block_hash, issuance_id, input_ids, outputs }) {
  return Buffer.from(sha256(`shynotes-${op}-v3\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(input_ids || []).join(',')}\0${outputsHash(outputs)}`), 'hex');
}

// What the tenant authority signs (mint, burn).
function notesMessage(op, { tenant, asset_id, nonce, beacon_block_hash, issuance_id, input_ids, outputs }) {
  return Buffer.from(sha256(`shynotes-${op}-authority-v3\0${tenant}\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(input_ids || []).join(',')}\0${outputsHash(outputs)}`), 'hex');
}

function noteID(beaconHash, nonce, index) {
  const i = Buffer.alloc(4); i.writeUInt32BE(index);
  return sha256(Buffer.concat([Buffer.from(beaconHash, 'hex'), Buffer.from(nonce, 'hex'), i]));
}

function admissionFailureCode(error) {
  const codes = {
    'Invalid receive address': 'invalid_address',
    'Invalid nonce or stale ledger beacon': 'invalid_or_expired_beacon',
    'Invalid note': 'invalid_note',
    'Invalid spend proof': 'invalid_spend_proof',
    'Invalid transfer proof': 'invalid_transfer_proof',
    'Too many transfers for one release': 'too_many_transfers',
    'Invalid spend point': 'invalid_address',
    'Does not own the note': 'owner_mismatch',
    'Note is not unspent': 'note_spent',
    'Issuance is not pending': 'issuance_not_pending',
    'Invalid authority signature': 'invalid_authority_signature',
    'Unsupported admission envelope': 'invalid_envelope',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// snapshot: /<tenant>/notes/records/<asset>; issuances: /<tenant>/notes/issuances/<asset>
// (pending only); authorityKeys: the tenant manifest's governance.authority_keys (hex).
function buildNotesRelease({ tenant, asset_id, snapshot, issuances, envelopes, authorityKeys, beacons }, ctx) {
  if (!ASSET_ID.test(String(asset_id))) fail('Invalid asset');
  const records = JSON.parse(snapshot.records);
  const period = records.period;
  if (records.contract !== DOMAIN + '-records-v1' || period?.period_id !== asset_id || period.status !== 'open') fail('Scope is not open');
  if (recordsRoot(DOMAIN, asset_id, snapshot.records) !== snapshot.records_root) fail('Snapshot commitment mismatch');
  if (!Array.isArray(envelopes) || !envelopes.length || envelopes.length > 64) fail('Invalid admission batch');
  const notes = new Map(records.submissions.map(s => [s.submission_id, { ...s }]));
  const holders = new Set(records.participants.map(p => p.identity_hash));
  if (notes.size !== records.submissions.length || holders.size !== records.participants.length || notes.size !== holders.size) fail('Invalid two-list snapshot');
  const pending = new Map((issuances || []).filter(i => i.asset_id === asset_id && !i.applied).map(i => [i.issuance_id, i]));
  const authorities = (authorityKeys || []).filter(k => pq.PUB_HEX.test(String(k).toLowerCase())).map(k => pq.publicKeyFromHex(String(k).toLowerCase()));
  const byAuthority = (message, sig) => authorities.some(k => pq.verify(k, message, sig));
  const applied = [];
  const transfers = [];
  let newEnrollments = 0;

  for (const [submissionIndex, envelope] of envelopes.entries()) {
    try {
      const { op, data } = envelope || {};
      if (!['pay', 'mint'].includes(op) || data?.scoping_id !== asset_id) fail('Unsupported admission envelope');
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
      const outputs = data.outputs;
      const inputs = op === 'mint' ? [] : data.inputs;
      if (!Array.isArray(outputs) || !outputs.length || outputs.length > zk.MAX_OUTPUTS || !Array.isArray(inputs) || inputs.length > zk.MAX_INPUTS) fail('Unsupported admission envelope');
      if (op === 'pay' && !inputs.length) fail('Unsupported admission envelope');
      if (typeof data.proof !== 'string' || !data.proof) fail('Invalid transfer proof');
      const issuanceID = op === 'mint' ? data.issuance_id : data.burn;
      const ids = outputs.map((_, i) => noteID(data.beacon_block_hash, data.submission_nonce, i));
      const inputIDs = inputs.map(i => i?.note_id);
      if (inputIDs.some(id => !hex32(id)) || new Set(inputIDs).size !== inputIDs.length) fail('Unsupported admission envelope');

      // Already published: every input gone, every output in place.
      if (ids.every(id => notes.has(id)) && inputIDs.every(id => !notes.has(id)) && (!issuanceID || !pending.has(issuanceID))) continue;

      const placed = outputs.map((o, i) => {
        if (!hex32(o?.commitment) || !canonicalBase64(o.amount_ct, 8) || !canonicalBase64(o.kem_ct, KEM_CT_BYTES) || !hex32(o.owner_hash) || !hex32(o.tag)) fail('Invalid note');
        const holder = checkAddress(o.address, tenant, ctx);
        if (noteOwner(o.address.spend_point, o.tag) !== o.owner_hash) fail('Invalid note');
        return { id: ids[i], holder, note: { submission_id: ids[i], payload: { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct }, owner_hash: o.owner_hash } };
      });
      const fields = { tenant, asset_id, nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash, issuance_id: issuanceID, input_ids: inputIDs, outputs };
      if (transfers.length >= MAX_RELEASE_TRANSFERS) fail('Too many transfers for one release');

      const removed = [];
      const spent = [];
      for (const input of inputs) {
        const note = notes.get(input.note_id);
        if (!note) fail('Note is not unspent');
        if (!hex32(input.tag)) fail('Does not own the note');
        const holder = checkAddress(input.address, tenant, ctx);
        if (noteOwner(input.address.spend_point, input.tag) !== note.owner_hash) fail('Does not own the note');
        const h = holderHash(ctx.keys, tenant, asset_id, holder, input.note_id);
        if (!holders.has(h)) fail('Does not own the note');
        spent.push({ owner: note.owner_hash, value: note.payload.commitment });
        removed.push([input.note_id, h]);
      }

      let mint = 0, burn = 0;
      if (issuanceID !== undefined) {
        const is = pending.get(issuanceID);
        if (!hex32(issuanceID) || !is || applied.includes(issuanceID)) fail('Issuance is not pending');
        if ((op === 'mint') !== (is.delta > 0)) fail('Issuance is not pending');
        if (!byAuthority(notesMessage(op, fields), data.authority_sig)) fail('Invalid authority signature');
        if (op === 'mint' && is.mint_outputs !== outputsHash(outputs)) fail('Issuance is not pending');
        if (op === 'mint') mint = is.delta; else burn = -is.delta;
      } else if (op === 'mint') fail('Issuance is not pending');
      if (!zk.verifyTransfer(Buffer.from(data.proof, 'base64'), spent, outputs.map(o => o.commitment), mint, burn, transferMessage(op, fields))) fail('Invalid transfer proof');

      for (const [id, h] of removed) { notes.delete(id); holders.delete(h); }
      for (const p of placed) {
        if (notes.has(p.id)) fail('Unsupported admission envelope');
        notes.set(p.id, p.note);
        holders.add(holderHash(ctx.keys, tenant, asset_id, p.holder, p.id));
        newEnrollments++;
      }
      if (issuanceID !== undefined) applied.push(issuanceID);
      transfers.push({ op, submission_nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash,
        ...(issuanceID !== undefined ? { issuance_id: issuanceID } : {}), ...(op === 'pay' ? { inputs: inputIDs } : {}),
        outputs: outputs.length, proof: data.proof });
    } catch (error) { error.submissionIndex = submissionIndex; throw error; }
  }
  if (notes.size !== holders.size) fail('Admission broke count-match');
  const release = {
    contract: DOMAIN + '-separated-release-v1', scoping_id: asset_id, expected_records_root: snapshot.records_root,
    submissions: [...notes.values()].sort((a, b) => (a.submission_id < b.submission_id ? -1 : 1)),
    participants: [...holders].sort().map(identity_hash => ({ identity_hash })),
    new_enrollments: newEnrollments,
  };
  if (applied.length) release.applied = applied;
  if (transfers.length) release.transfers = transfers;
  return release;
}

function signNotesRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash('sha256').update(DOMAIN + '-separated-release-v1\0').update(data).digest();
  return { type: TX_RELEASE, data: release, signature: crypto.sign(null, message, privateKey).toString('base64') };
}

module.exports = {
  RECEIVE_SCOPE, notesKeys, noteOwner, addressID, addressRequestMessage, issueAddress, checkAddress,
  holderHash, outputsHash, transferMessage, notesMessage, amountKeys, maskAmount, noteID, buildNotesRelease, signNotesRelease, admissionFailureCode,
};
