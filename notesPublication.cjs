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
// Two envelopes, each against one asset's records (scoping_id = asset id;
// submission_nonce and beacon_block_hash/height as every two-list envelope):
//   pay   inputs [{note_id, tag, address}] (1 to 8), one zero-knowledge spend
//         proof that the holder knows s and the tag of every input (zkNotes,
//         bound to payMessage), outputs [{amount, kem_ct, owner_hash, tag,
//         address}] summing to the inputs, less a burn when `burn` names a
//         pending issuance (then the tenant authority co-signs: a burn is a
//         redemption it settles).
//   mint  a pending issuance's delta placed into outputs, signed by a tenant
//         authority key; the issuance on chain names the outputs' hash
//         (mint_outputs), so this gate can't place it anywhere else.
//   recover  a holder who lost the spend secret (a lost phone) moves their
//         public notes, inputs [note_id] (1 to 32), into outputs for a new
//         address of the same person. No spend proof is possible: the
//         approval (recovery_authorization) is this enclave's, after a fresh
//         Didit scan on the new device, and the tenant's reconciling
//         authority's, which co-signs only notes paid to addresses that person
//         registered (recoveryAuthorizations.cjs). Every input's List 2 holder
//         hash must be that identity's, and every output's address too.
// The release names the issuances it applies (`applied`) and carries one
// `transfers` entry per payment, mint and recovery; the chain verifies each payment's
// proof and each mint's outputs itself, checks conservation, that spent ids
// never return and that notes never change.
//
// Committed assets (the asset record's committed: true; core shynotes):
// a note on the ledger is {commitment, amount_ct, kem_ct}, commitment =
// amountCommitment(asset, amount, blind). The payee derives blind and the
// amount's mask from the KEM shared secret (amountKeys). Inputs and outputs
// carry their openings {amount, blind} to this gate, which checks every
// commitment and conservation and publishes no opening, except a mint's
// outputs and a redemption's burned notes (whole notes, no change), whose
// amounts are public anyway (the issuance says how much).
//
// Residual (same as shystore's gate): the relay that forwards an envelope sees
// the note ids an address spends and the amounts it pays; the ledger does not.
const crypto = require('node:crypto');
const pq = require('./pqKey.cjs');
const { recordsRoot } = require('./twoListPublication.cjs');
const zk = require('./zkNotes.cjs');

const DOMAIN = 'shynotes';
const TX_RELEASE = 3;
const KEM_PUB_BYTES = 1184;
const KEM_CT_BYTES = 1088;
const MAX_SUPPLY = 2 ** 53 - 1;
const MAX_NOTES = 64;
const ASSET_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_RELEASE_PAYS = 6; // core zkmembership.MaxReleaseProofs: ~60 KB per proof
const MAX_RECOVER_INPUTS = 32; // core shynotes.MaxRecoverInputs
const RECEIVE_SCOPE = tenant => `${tenant}/notes/receive`;

const hex32 = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const sha256 = v => crypto.createHash('sha256').update(v).digest('hex');
const fail = message => { throw new Error(message); };
const amountOK = v => Number.isSafeInteger(v) && v >= 1 && v <= MAX_SUPPLY;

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
function outputsHash(outputs, committed = false) {
  return sha256(outputs.map(o => committed
    ? `${o.owner_hash}:${o.commitment}:${o.amount_ct}:${sha256(String(o.kem_ct))}`
    : `${o.owner_hash}:${o.amount}:${sha256(String(o.kem_ct))}`).join('\n'));
}

function amountCommitment(asset, amount, blindHex) {
  return sha256(`shynotes-amount-v1\0${asset}\0${amount}\0${blindHex}`);
}

// What payer and payee derive from the KEM shared secret for a committed
// note: the commitment's blind, and the mask over the 8-byte amount.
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

// What a payment's spend proof is bound to (core shynotes.PayMessage).
function payMessage({ asset_id, nonce, beacon_block_hash, issuance_id, input_ids, outputs, committed = false }) {
  return Buffer.from(sha256(`shynotes-pay-v2\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(input_ids || []).join(',')}\0${outputsHash(outputs, committed)}`), 'hex');
}

// What the tenant authority signs (mint, burn).
function notesMessage(op, { tenant, asset_id, nonce, beacon_block_hash, issuance_id, input_ids, outputs, committed = false }) {
  return Buffer.from(sha256(`shynotes-${op}-authority-v2\0${tenant}\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(input_ids || []).join(',')}\0${outputsHash(outputs, committed)}`), 'hex');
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
    'Invalid spend point': 'invalid_address',
    'Does not own the note': 'owner_mismatch',
    'Note is not unspent': 'note_spent',
    'Issuance is not pending': 'issuance_not_pending',
    'Invalid authority signature': 'invalid_authority_signature',
    'Value not conserved': 'value_not_conserved',
    'Invalid opening': 'invalid_opening',
    'A redemption burns whole published notes': 'redemption_not_whole',
    'Unsupported admission envelope': 'invalid_envelope',
    'Missing recovery co-authorization': 'recovery_unauthorized',
    'Recovery scope mismatch': 'recovery_unauthorized',
    'Invalid recovery co-authorization': 'recovery_unauthorized',
    'A recovery moves public notes to its own holder': 'recovery_refused',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// snapshot: /<tenant>/notes/records/<asset>; issuances: /<tenant>/notes/issuances/<asset>
// (pending only); authorityKeys: the tenant manifest's governance.authority_keys (hex).
// committed: the asset record's committed flag (/<tenant>/notes/asset/<asset>).
// reconcileKey: the tenant RA's key (server.js tenantReconcileKey); none: no recovery.
function buildNotesRelease({ tenant, asset_id, snapshot, issuances, envelopes, authorityKeys, beacons, committed = false, reconcileKey = null, now = Math.floor(Date.now() / 1000) }, ctx) {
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
  const openings = [];
  const transfers = [];
  let pays = 0;
  const published = new Set(notes.keys());
  let newEnrollments = 0;

  for (const [submissionIndex, envelope] of envelopes.entries()) {
    try {
      const { op, data } = envelope || {};
      if (!['pay', 'mint', 'recover'].includes(op) || data?.scoping_id !== asset_id) fail('Unsupported admission envelope');
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
      const outputs = data.outputs;
      const inputs = op === 'mint' ? [] : data.inputs;
      if (!Array.isArray(outputs) || outputs.length > MAX_NOTES || !Array.isArray(inputs) || inputs.length > (op === 'recover' ? MAX_RECOVER_INPUTS : zk.MAX_INPUTS)) fail('Unsupported admission envelope');
      if (op === 'recover' && data.burn !== undefined) fail('Unsupported admission envelope');
      const issuanceID = op === 'mint' ? data.issuance_id : data.burn;
      const ids = outputs.map((_, i) => noteID(data.beacon_block_hash, data.submission_nonce, i));
      const inputIDs = op === 'recover' ? inputs : inputs.map(i => i?.note_id);
      if (inputIDs.some(id => !hex32(id)) || new Set(inputIDs).size !== inputIDs.length) fail('Unsupported admission envelope');

      // Already published: every input gone, every output in place.
      if (ids.length && ids.every(id => notes.has(id)) && inputIDs.every(id => !notes.has(id)) && (!issuanceID || !pending.has(issuanceID))) continue;

      let outTotal = 0;
      const placed = outputs.map((o, i) => {
        if (!amountOK(o?.amount) || !canonicalBase64(o.kem_ct, KEM_CT_BYTES) || !hex32(o.owner_hash) || !hex32(o.tag)) fail('Invalid note');
        if (committed && (!hex32(o.blind) || !canonicalBase64(o.amount_ct, 8) || amountCommitment(asset_id, o.amount, o.blind) !== o.commitment)) fail('Invalid opening');
        const holder = checkAddress(o.address, tenant, ctx);
        if (noteOwner(o.address.spend_point, o.tag) !== o.owner_hash) fail('Invalid note');
        outTotal += o.amount;
        if (outTotal > MAX_SUPPLY) fail('Value not conserved');
        const payload = committed ? { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct } : { amount: o.amount, kem_ct: o.kem_ct };
        return { id: ids[i], holder, opening: committed ? { submission_id: ids[i], amount: o.amount, blind: o.blind } : null, note: { submission_id: ids[i], payload, owner_hash: o.owner_hash } };
      });
      const fields = { tenant, asset_id, nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash, issuance_id: issuanceID, input_ids: inputIDs, outputs, committed };
      const message = notesMessage(op, fields);

      let inTotal = 0;
      const removed = [];
      const inputOpenings = [];
      if (op === 'pay') {
        if (!inputs.length || typeof data.proof !== 'string') fail('Unsupported admission envelope');
        if (++pays > MAX_RELEASE_PAYS) fail('Too many payments for one release');
        const owners = [];
        for (const input of inputs) {
          const note = notes.get(input.note_id);
          if (!note) fail('Note is not unspent');
          if (!hex32(input.tag)) fail('Does not own the note');
          const holder = checkAddress(input.address, tenant, ctx);
          if (noteOwner(input.address.spend_point, input.tag) !== note.owner_hash) fail('Does not own the note');
          owners.push(note.owner_hash);
          const h = holderHash(ctx.keys, tenant, asset_id, holder, input.note_id);
          if (!holders.has(h)) fail('Does not own the note');
          if (committed) {
            if (!amountOK(input.amount) || !hex32(input.blind) || amountCommitment(asset_id, input.amount, input.blind) !== note.payload.commitment) fail('Invalid opening');
            inputOpenings.push({ submission_id: input.note_id, amount: input.amount, blind: input.blind });
            inTotal += input.amount;
          } else inTotal += note.payload.amount;
          removed.push([input.note_id, h]);
        }
        if (!zk.verifySpend(Buffer.from(data.proof, 'base64'), owners, payMessage(fields))) fail('Invalid spend proof');
      }
      let recovery = null;
      if (op === 'recover') {
        if (committed || !inputs.length || !outputs.length) fail('A recovery moves public notes to its own holder');
        const approved = require('./recoveryAuthorizations.cjs').verifyNotesRecoveryApproval(tenant, { scoping_id: asset_id, inputs: inputIDs,
          submission_nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash, outputs_hash: outputsHash(outputs) }, data.recovery_authorization, ctx.publicKey, reconcileKey, now);
        recovery = approved.recovery;
        if (placed.some(p => p.holder !== approved.identity_hash)) fail('A recovery moves public notes to its own holder');
        for (const id of inputIDs) {
          const note = notes.get(id);
          if (!note) fail('Note is not unspent');
          const h = holderHash(ctx.keys, tenant, asset_id, approved.identity_hash, id);
          if (!holders.has(h)) fail('Does not own the note');
          inTotal += note.payload.amount;
          removed.push([id, h]);
        }
      }

      let delta = 0;
      if (issuanceID !== undefined) {
        const is = pending.get(issuanceID);
        if (!hex32(issuanceID) || !is || applied.includes(issuanceID)) fail('Issuance is not pending');
        if ((op === 'mint') !== (is.delta > 0)) fail('Issuance is not pending');
        if (!byAuthority(message, data.authority_sig)) fail('Invalid authority signature');
        if (op === 'mint' && is.mint_outputs !== outputsHash(outputs, committed)) fail('Issuance is not pending');
        delta = is.delta;
      } else if (op === 'mint') fail('Issuance is not pending');
      if (outTotal !== inTotal + delta) fail('Value not conserved');
      if (op === 'mint' && !outputs.length) fail('Value not conserved');
      if (committed && issuanceID !== undefined) {
        // The ledger checks a mint's and a redemption's opened amounts: a
        // redemption burns notes already on the ledger, whole.
        if (op === 'pay' && (outputs.length || inputIDs.some(id => !published.has(id)))) fail('A redemption burns whole published notes');
        openings.push(...(op === 'mint' ? placed.map(p => p.opening) : inputOpenings));
      }

      for (const [id, h] of removed) { notes.delete(id); holders.delete(h); }
      for (const p of placed) {
        if (notes.has(p.id)) fail('Unsupported admission envelope');
        const h = holderHash(ctx.keys, tenant, asset_id, p.holder, p.id);
        notes.set(p.id, p.note);
        holders.add(h);
        newEnrollments++;
      }
      if (issuanceID !== undefined) applied.push(issuanceID);
      transfers.push({ op, submission_nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash,
        ...(issuanceID !== undefined ? { issuance_id: issuanceID } : {}), ...(op !== 'mint' ? { inputs: inputIDs } : {}),
        outputs: outputs.length, ...(op === 'pay' ? { proof: data.proof } : {}), ...(recovery ? { recovery } : {}) });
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
  if (openings.length) release.openings = openings;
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
  holderHash, outputsHash, payMessage, notesMessage, amountCommitment, amountKeys, maskAmount, noteID, buildNotesRelease, signNotesRelease, admissionFailureCode,
};
