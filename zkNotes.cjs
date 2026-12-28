// Note spend proofs for the notes gate (notesPublication.cjs): the same
// WebAssembly build of zk/membership that the chain runs (core
// protocol/zkmembership/membership.wasm, copied here byte for byte), so the
// gate refuses exactly what the chain would. A fresh instance per call.
const fs = require('node:fs');
const path = require('node:path');

const module_ = new WebAssembly.Module(fs.readFileSync(path.join(__dirname, 'membership.wasm')));
const HEX32 = /^[0-9a-f]{64}$/;
const MAX_INPUTS = 8;

function run(fn) {
  const x = new WebAssembly.Instance(module_, {}).exports;
  const put = (bytes) => {
    const b = Buffer.from(bytes);
    const p = x.shy_alloc(Math.max(b.length, 1));
    new Uint8Array(x.memory.buffer, p, b.length).set(b);
    return p;
  };
  const get = (p, n) => Buffer.from(new Uint8Array(x.memory.buffer, p, n));
  return fn(x, put, get);
}

/** A note's owner from its address's spend point and its tag (hex), or null. */
function noteOwner(pointHex, tagHex) {
  if (!HEX32.test(pointHex || '') || !HEX32.test(tagHex || '')) return null;
  return run((x, put, get) => {
    const o = put(Buffer.alloc(32));
    return x.shy_note_owner(put(Buffer.from(pointHex, 'hex')), put(Buffer.from(tagHex, 'hex')), o) === 0 ? get(o, 32).toString('hex') : null;
  });
}

const MAX_OUTPUTS = 8;
const MAX_AMOUNT = 2 ** 48 - 1;
const hexes = list => Buffer.from(list.join(''), 'hex');

/** A note's value commitment: Poseidon2(amount limbs, blind), hex; null if out of range. */
function noteValue(amount, blindHex) {
  if (!Number.isSafeInteger(amount) || amount < 0 || amount > MAX_AMOUNT || !HEX32.test(blindHex || '')) return null;
  return run((x, put, get) => {
    const o = put(Buffer.alloc(32));
    return x.shy_note_value(BigInt(amount), put(Buffer.from(blindHex, 'hex')), o) === 0 ? get(o, 32).toString('hex') : null;
  });
}

/** Whether proof shows a transfer (notes.rs v4): a device registered under
 *  registryRoot for the person who owns every input spends the notes behind
 *  these nullifiers (each under notesRoot), the hidden values balance
 *  (inputs + mint = outputs + burn) and lie in range. nullifiers and outputs:
 *  hex; a mint passes no nullifiers and its roots are ignored. */
function verifyTransfer(proof, nullifiers, notesRoot, registryRoot, outputs, mint, burn, msg) {
  if (!proof?.length || proof.length > 256 * 1024 || nullifiers.length > MAX_INPUTS || !outputs.length || outputs.length > MAX_OUTPUTS) return false;
  if ([...nullifiers, ...outputs].some(v => !HEX32.test(v || ''))) return false;
  if (nullifiers.length && (!HEX32.test(notesRoot || '') || !HEX32.test(registryRoot || ''))) return false;
  if (![mint, burn].every(v => Number.isSafeInteger(v) && v >= 0 && v <= MAX_AMOUNT)) return false;
  const zero = '00'.repeat(32);
  return run((x, put) => x.shy_transfer_verify(put(proof), proof.length, put(hexes(nullifiers)), nullifiers.length,
    put(Buffer.from(notesRoot || zero, 'hex')), put(Buffer.from(registryRoot || zero, 'hex')),
    put(hexes(outputs)), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length) === 1);
}

function hash32(name, aHex, bHex) {
  return run((x, put, get) => {
    const o = put(Buffer.alloc(32));
    return x[name](put(Buffer.from(aHex, 'hex')), put(Buffer.from(bHex, 'hex')), o) === 0 ? get(o, 32).toString('hex') : null;
  });
}

/** A wire key's spend point (tests); devices compute their own. */
function notePoint(wireKeyHex) {
  return run((x, put, get) => { const o = put(Buffer.alloc(32)); x.shy_note_point(put(Buffer.from(wireKeyHex, 'hex')), o); return get(o, 32).toString('hex'); });
}
const noteNullifier = (wireKeyHex, tagHex) => hash32('shy_note_nullifier', wireKeyHex, tagHex);
const noteLeaf = (ownerHex, valueHex) => hash32('shy_note_leaf', ownerHex, valueHex);
const deviceLeaf = (secretHex, pointHex) => hash32('shy_device_leaf', secretHex, pointHex);

/** A Merkle root over 32-byte hex leaves (the registry's and the note tree's). */
function root(leaves) {
  return run((x, put, get) => {
    const o = put(Buffer.alloc(32));
    return x.shy_root(put(Buffer.concat([Buffer.alloc(0), ...leaves.map(l => Buffer.from(l, 'hex'))])), leaves.length, o) === 0 ? get(o, 32).toString('hex') : null;
  });
}

/** A transfer proof (tests and issuers; devices prove natively). spender:
 *  {wireKeyHex, deviceHex, registry: [hex], registryIndex, notes: [hex]} (omit for a mint);
 *  inputs: [{tagHex, amount, blindHex, index}], outputs: [{amount, blindHex}]. */
function proveTransfer(spender, inputs, outputs, mint, burn, msg) {
  const u64 = v => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const sp = spender || { wireKeyHex: '00'.repeat(32), deviceHex: '00'.repeat(32), registry: [], registryIndex: 0, notes: [] };
  const ins = Buffer.concat(inputs.map(i => Buffer.concat([Buffer.from(i.tagHex, 'hex'), u64(i.amount), Buffer.from(i.blindHex, 'hex'), u32(i.index)])));
  const outs = Buffer.concat(outputs.map(o => Buffer.concat([u64(o.amount), Buffer.from(o.blindHex, 'hex')])));
  return run((x, put, get) => {
    const r = x.shy_transfer_prove(put(Buffer.from(sp.wireKeyHex, 'hex')), put(Buffer.from(sp.deviceHex, 'hex')), put(hexes(sp.registry)), sp.registry.length, sp.registryIndex,
      put(hexes(sp.notes)), sp.notes.length, put(ins), inputs.length, put(outs), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length,
      put(require('node:crypto').randomBytes(32)));
    const n = new DataView(x.memory.buffer).getUint32(r, true);
    if (!n) throw new Error('invalid transfer');
    return get(r + 4, n);
  });
}

module.exports = { noteOwner, noteValue, verifyTransfer, notePoint, noteNullifier, noteLeaf, deviceLeaf, root, proveTransfer, MAX_INPUTS, MAX_OUTPUTS, MAX_AMOUNT };
