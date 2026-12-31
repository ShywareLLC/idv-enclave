// The admission gate for wire notes (core domain/state/shynotes, v4): money
// as two lists. Each note is a List 1 entry {commitment, amount_ct, kem_ct}
// under a one-time owner commitment; each note has one List 2 entry, a holder
// hash this gate derives privately, so the ledger never pairs a holder with a
// note and the lists stay the same length. Both lists only grow: a release
// lists only the notes it adds.
//
// The person. Each person has one wire key W, re-derived on every device
// from two halves: this enclave's (wireHalf, released over Oblivious HTTP on
// the config's identity check: sign-in, or Didit where the config opts in)
// and the reconciling authority's (released against this enclave's signed
// ticket, sealed to the device). Neither alone knows W. W gives the spend
// point P = Poseidon2(W || 3), the nullifier key, and the receive (ML-KEM-768)
// key, so a person's receive address is the same on every device:
//   {tenant, kem_pub, spend_point, holder, sig}
// holder is the person's identity_hash for "<tenant>/notes/receive", sealed
// to this enclave deterministically (the same address on every request), so
// payers and relays carry it without reading it; sig is this enclave's.
//
// The device. Each device registers its own leaf H(d || 1 || 1 || P[0..6])
// in the tenant's member registry; d never leaves it. A spend proves such a
// leaf under a current registry root, so a suspended device can't spend.
//
// Payer initiated: the payer encapsulates to kem_pub, derives tag =
// sha256("shynotes-tag-v1\0" || shared secret), and writes owner_hash =
// Poseidon2(P || tag), the value commitment, the masked amount and the
// ciphertext; the payee finds its notes by trial decapsulation. The payer
// knows P and the tag but not W, so it can neither spend nor tell when the
// payee spends (the nullifier needs W).
//
// Two envelopes, each against one asset's records (scoping_id = asset id;
// submission_nonce and beacon_block_hash/height as every two-list envelope):
//   pay   nullifiers (1 to 8), notes_root, registry_root, outputs
//         [{commitment, amount_ct, kem_ct, owner_hash, tag, address}] (1 to 8)
//         and one transfer proof (core zk/membership notes.rs v4). `burn`
//         names a pending burn issuance, co-signed by the tenant authority.
//   mint  a pending issuance's delta placed into outputs, signed by a tenant
//         authority key, with the issuer's proof that the outputs' hidden
//         values total the delta; the issuance on chain names the outputs'
//         hash (mint_outputs), so this gate can't place it anywhere else.
// This gate checks everything the chain will (nullifiers unseen, the note
// root one the chain held, the registry root current, the proof), so one bad
// envelope never stalls a release. It sees which address each output goes to
// (for List 2), never an amount, and never which notes a pay spends.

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
  return { seal: derive('shynotes-holder-seal-v1'), hash: derive('shynotes-holder-hash-v1'),
    wire: derive('shynotes-wire-half-v1'), ticket: derive('shynotes-wire-ticket-person-v1') };
}

// Poseidon2(spend point || tag), as the chain's spend proof sees it.
function noteOwner(spendPoint, tag) {
  return zk.noteOwner(spendPoint, tag);
}

function addressMessage(a) {
  return Buffer.from(sha256(`shynotes-address-v4\0${a.tenant}\0${a.kem_pub}\0${a.spend_point}\0${a.holder}`), 'hex');
}
const addressID = a => addressMessage(a).toString('hex');

// What the receive scope's device key signs to ask for an address with this receive key and spend point.
function addressRequestMessage(tenant, kemPub, spendPoint) {
  return `shynotes-address-request-v4:${tenant}:${kemPub}:${spendPoint}`;
}

// Deterministic: the same person in the same tenant always seals to the same
// holder, so their address is one value on every device.
function sealHolder(keys, tenant, identityHash) {
  const iv = crypto.createHmac('sha256', keys.seal).update(`shynotes-holder-iv-v1\0${tenant}\0${identityHash}`).digest().subarray(0, 12);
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
// identity_hash), spend_pub the device's key for that scope) and that key's
// proof that it asks for this receive key and spend point. The address names
// no device key.
function issueAddress({ tenant, kem_pub, spend_pub, spend_point, identity_hash, idv_attestation_sig, proof }, { keys, publicKey, privateKey }) {
  if (typeof kem_pub !== 'string' || !/^[0-9a-f]+$/.test(kem_pub) || kem_pub.length !== KEM_PUB_BYTES * 2) fail('Invalid receive key');
  if (!hex32(spend_point) || zk.noteOwner(spend_point, '00'.repeat(32)) === null) fail('Invalid spend point');
  if (!pq.PUB_HEX.test(spend_pub || '') || !hex32(identity_hash)) fail('Invalid enrollment identity or device key');
  const enrollment = crypto.createHash('sha256').update(spend_pub + RECEIVE_SCOPE(tenant) + identity_hash).digest();
  if (!pq.verify(publicKey, enrollment, idv_attestation_sig)) fail('Invalid enrollment authority signature');
  if (!pq.verify(pq.publicKeyFromHex(spend_pub), addressRequestMessage(tenant, kem_pub, spend_point), proof)) fail('Invalid device signature');
  const address = { tenant, kem_pub, spend_point, holder: sealHolder(keys, tenant, identity_hash) };
  return { ...address, sig: crypto.sign(null, addressMessage(address), privateKey).toString('base64') };
}

// A receive address this enclave issued for this tenant -> the holder's identity_hash.
function checkAddress(address, tenant, ctx) {
  const a = address || {};
  if (a.tenant !== tenant || !hex32(a.spend_point) || typeof a.kem_pub !== 'string' || a.kem_pub.length !== KEM_PUB_BYTES * 2) fail('Invalid receive address');
  if (!pq.verify(ctx.publicKey, addressMessage({ tenant: a.tenant, kem_pub: a.kem_pub, spend_point: a.spend_point, holder: a.holder }), a.sig)) fail('Invalid receive address');
  return openHolder(ctx.keys, tenant, a.holder);
}

// -- The wire key's halves ------------------------------------------------
// person: the identity hash the config's identity check gives for
// "<tenant>/notes/wire". This enclave's half, and the ticket the reconciling
// authority checks before releasing its half sealed to the device's one-time
// ML-KEM-768 key. The ticket names the person only as a pseudonym keyed by
// this enclave (the RA learns nothing it could match elsewhere).
const WIRE_SCOPE = tenant => `${tenant}/notes/wire`;
// The scopes a split key (enclave half + RA half) serves: a person's wire key,
// or a store bucket's default sealer ("<tenant>/store/<bucket>/seal"). The
// person, and so the half and the ticket's pseudonym, are per scope.
const STORE_BUCKET = /^[A-Za-z0-9._:-]{1,128}$/;
/** "<tenant>/mail/seal": a mail account's owner key (Keybox x Shyware mailboxes derive their keys from it on the device). */
const MAIL_SEAL_SCOPE = (tenant) => `${tenant}/mail/seal`;
function splitKeyScope(tenant, scope) {
  if (typeof scope !== 'string') return null;
  if (scope === WIRE_SCOPE(tenant) || scope === MAIL_SEAL_SCOPE(tenant)) return scope;
  const prefix = `${tenant}/store/`;
  if (!scope.startsWith(prefix) || !scope.endsWith('/seal')) return null;
  return STORE_BUCKET.test(scope.slice(prefix.length, -'/seal'.length)) ? scope : null;
}
// Ledgers that are one consumer's own chain, with no tenant registry to read a
// manifest from: the split key's tenant and identity provider are declared
// here (Thumbprint's shyconfig: identity.provider didit). A Thumbprint
// account's split key (e.g. "thumbprint/store/solicitations/seal", its contact
// card) is proven with its Didit device credential, and its RA half is held by
// Thumbprint's server, the shyvoting RA.
const DEDICATED_LEDGERS = Object.freeze({ thumbprint: Object.freeze({ tenant: 'thumbprint', provider: 'didit' }) });
/** The declared manifest of a dedicated ledger's tenant, or null. */
function dedicatedManifest(ledger, tenant) {
  const d = Object.prototype.hasOwnProperty.call(DEDICATED_LEDGERS, ledger) ? DEDICATED_LEDGERS[ledger] : null;
  return d && d.tenant === tenant ? { identity: { provider: d.provider } } : null;
}
const WIRE_TICKET_TTL_S = 300;
const TICKET_CONTRACT = 'shynotes-wire-ticket-v1';

function wireHalf(keys, tenant, person) {
  if (!hex32(person)) fail('Invalid person');
  return crypto.createHmac('sha256', keys.wire).update(`${tenant}\0${person}`).digest('hex');
}

function ticketMessage(t) {
  return crypto.createHash('sha256').update(TICKET_CONTRACT + '\0' + JSON.stringify([t.tenant, t.person, t.kem_pub, t.expires_at])).digest();
}

function wireTicket(keys, tenant, person, kemPub, privateKey, now = Math.floor(Date.now() / 1000)) {
  if (!hex32(person)) fail('Invalid person');
  if (typeof kemPub !== 'string' || !/^[0-9a-f]+$/.test(kemPub) || kemPub.length !== KEM_PUB_BYTES * 2) fail('Invalid receive key');
  const t = { contract: TICKET_CONTRACT, tenant, person: crypto.createHmac('sha256', keys.ticket).update(`${tenant}\0${person}`).digest('hex'),
    kem_pub: kemPub, expires_at: now + WIRE_TICKET_TTL_S };
  return { ...t, sig: crypto.sign(null, ticketMessage(t), privateKey).toString('base64') };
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

// What a transfer's proof is bound to (core shynotes.TransferMessage v4; op pay or mint).
function transferMessage(op, { asset_id, nonce, beacon_block_hash, issuance_id, nullifiers, notes_root, registry_root, outputs }) {
  return Buffer.from(sha256(`shynotes-${op}-v4\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(nullifiers || []).join(',')}\0${notes_root || ''}\0${registry_root || ''}\0${outputsHash(outputs)}`), 'hex');
}

// What the tenant authority signs (mint, burn).
function notesMessage(op, { tenant, asset_id, nonce, beacon_block_hash, issuance_id, nullifiers, outputs }) {
  return Buffer.from(sha256(`shynotes-${op}-authority-v4\0${tenant}\0${asset_id}\0${nonce}\0${beacon_block_hash}\0${issuance_id || ''}\0${(nullifiers || []).join(',')}\0${outputsHash(outputs)}`), 'hex');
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
    'Unknown note root': 'stale_notes_root',
    'Registry root is not current': 'device_not_registered',
    'Issuance is not pending': 'issuance_not_pending',
    'Invalid authority signature': 'invalid_authority_signature',
    'Unsupported admission envelope': 'invalid_envelope',
  };
  return Object.hasOwn(codes, error?.message) ? codes[error.message] : 'admission_rejected';
}

// snapshot: /<tenant>/notes/records/<asset>; issuances: /<tenant>/notes/issuances/<asset>
// (pending only); authorityKeys: the tenant manifest's governance.authority_keys (hex);
// chain: {nullifiers: Set (spent), notesRoots: Set (named roots the chain held),
// registryRoots: Set (the member registry's current roots)}.
function buildNotesRelease({ tenant, asset_id, snapshot, issuances, envelopes, authorityKeys, beacons, chain }, ctx) {
  if (!ASSET_ID.test(String(asset_id))) fail('Invalid asset');
  const records = JSON.parse(snapshot.records);
  const period = records.period;
  if (records.contract !== DOMAIN + '-records-v1' || period?.period_id !== asset_id || period.status !== 'open') fail('Scope is not open');
  if (recordsRoot(DOMAIN, asset_id, snapshot.records) !== snapshot.records_root) fail('Snapshot commitment mismatch');
  if (!Array.isArray(envelopes) || !envelopes.length || envelopes.length > 64) fail('Invalid admission batch');
  const listed = new Set(records.submissions.map(s => s.submission_id));
  const holders = new Set(records.participants.map(p => p.identity_hash));
  if (listed.size !== records.submissions.length || holders.size !== records.participants.length || listed.size !== holders.size) fail('Invalid two-list snapshot');
  const spentBefore = chain?.nullifiers || new Set();
  const pending = new Map((issuances || []).filter(i => i.asset_id === asset_id && !i.applied).map(i => [i.issuance_id, i]));
  const authorities = (authorityKeys || []).filter(k => pq.PUB_HEX.test(String(k).toLowerCase())).map(k => pq.publicKeyFromHex(String(k).toLowerCase()));
  const byAuthority = (message, sig) => authorities.some(k => pq.verify(k, message, sig));
  const applied = [];
  const transfers = [];
  const added = [];
  const addedHolders = [];
  const spent = new Set();

  for (const [submissionIndex, envelope] of envelopes.entries()) {
    try {
      const { op, data } = envelope || {};
      if (!['pay', 'mint'].includes(op) || data?.scoping_id !== asset_id) fail('Unsupported admission envelope');
      if (!hex32(data.submission_nonce) || !hex32(data.beacon_block_hash) || beacons[String(data.beacon_block_height)] !== data.beacon_block_hash) fail('Invalid nonce or stale ledger beacon');
      const outputs = data.outputs;
      const nullifiers = op === 'mint' ? [] : data.nullifiers;
      if (!Array.isArray(outputs) || !outputs.length || outputs.length > zk.MAX_OUTPUTS || !Array.isArray(nullifiers) || nullifiers.length > zk.MAX_INPUTS) fail('Unsupported admission envelope');
      if (op === 'pay' && !nullifiers.length) fail('Unsupported admission envelope');
      if (op === 'mint' && (data.notes_root !== undefined || data.registry_root !== undefined)) fail('Unsupported admission envelope');
      if (nullifiers.some(n => !hex32(n)) || new Set(nullifiers).size !== nullifiers.length) fail('Unsupported admission envelope');
      if (typeof data.proof !== 'string' || !data.proof) fail('Invalid transfer proof');
      const issuanceID = op === 'mint' ? data.issuance_id : data.burn;
      const ids = outputs.map((_, i) => noteID(data.beacon_block_hash, data.submission_nonce, i));

      // Already published: every output in place.
      if (ids.every(id => listed.has(id))) continue;
      if (ids.some(id => listed.has(id) || added.some(a => a.submission_id === id))) fail('Unsupported admission envelope');

      const placed = outputs.map((o, i) => {
        if (!hex32(o?.commitment) || !canonicalBase64(o.amount_ct, 8) || !canonicalBase64(o.kem_ct, KEM_CT_BYTES) || !hex32(o.owner_hash) || !hex32(o.tag)) fail('Invalid note');
        const holder = checkAddress(o.address, tenant, ctx);
        if (noteOwner(o.address.spend_point, o.tag) !== o.owner_hash) fail('Invalid note');
        return { holder, note: { submission_id: ids[i], payload: { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct }, owner_hash: o.owner_hash } };
      });
      const fields = { tenant, asset_id, nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash, issuance_id: issuanceID,
        nullifiers, notes_root: op === 'pay' ? data.notes_root : '', registry_root: op === 'pay' ? data.registry_root : '', outputs };
      if (transfers.length >= MAX_RELEASE_TRANSFERS) fail('Too many transfers for one release');
      if (op === 'pay') {
        if (nullifiers.some(n => spentBefore.has(n) || spent.has(n))) fail('Note is not unspent');
        if (!hex32(data.notes_root) || !chain?.notesRoots?.has(data.notes_root)) fail('Unknown note root');
        if (!hex32(data.registry_root) || !chain?.registryRoots?.has(data.registry_root)) fail('Registry root is not current');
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
      if (!zk.verifyTransfer(Buffer.from(data.proof, 'base64'), nullifiers, fields.notes_root, fields.registry_root, outputs.map(o => o.commitment), mint, burn, transferMessage(op, fields))) fail('Invalid transfer proof');

      for (const n of nullifiers) spent.add(n);
      for (const p of placed) {
        const h = holderHash(ctx.keys, tenant, asset_id, p.holder, p.note.submission_id);
        if (holders.has(h) || addedHolders.includes(h)) fail('Unsupported admission envelope');
        added.push(p.note);
        addedHolders.push(h);
      }
      if (issuanceID !== undefined) applied.push(issuanceID);
      transfers.push({ op, submission_nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash,
        ...(issuanceID !== undefined ? { issuance_id: issuanceID } : {}),
        ...(op === 'pay' ? { nullifiers, notes_root: data.notes_root, registry_root: data.registry_root } : {}),
        outputs: outputs.length, proof: data.proof });
    } catch (error) { error.submissionIndex = submissionIndex; throw error; }
  }
  if (!added.length) fail('Nothing to publish');
  const release = {
    contract: DOMAIN + '-separated-release-v1', scoping_id: asset_id, expected_records_root: snapshot.records_root,
    submissions: added.sort((a, b) => (a.submission_id < b.submission_id ? -1 : 1)),
    participants: addedHolders.sort().map(identity_hash => ({ identity_hash })),
    new_enrollments: added.length,
  };
  if (applied.length) release.applied = applied;
  release.transfers = transfers;
  return release;
}

function signNotesRelease(release, privateKey) {
  const data = JSON.stringify(release);
  const message = crypto.createHash('sha256').update(DOMAIN + '-separated-release-v1\0').update(data).digest();
  return { type: TX_RELEASE, data: release, signature: crypto.sign(null, message, privateKey).toString('base64') };
}

module.exports = {
  RECEIVE_SCOPE, WIRE_SCOPE, MAIL_SEAL_SCOPE, splitKeyScope, dedicatedManifest, DEDICATED_LEDGERS, wireHalf, wireTicket, ticketMessage, WIRE_TICKET_TTL_S, notesKeys, noteOwner, addressID, addressRequestMessage, issueAddress, checkAddress,
  holderHash, outputsHash, transferMessage, notesMessage, amountKeys, maskAmount, noteID, buildNotesRelease, signNotesRelease, admissionFailureCode,
};
