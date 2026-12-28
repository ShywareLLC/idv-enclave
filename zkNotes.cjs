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

/** Whether proof shows a transfer: the payer holds every input's owner, the
 *  hidden values balance (inputs + mint = outputs + burn) and lie in range.
 *  inputs: [{owner, value}] (hex), outputs: [value hex]. */
function verifyTransfer(proof, inputs, outputs, mint, burn, msg) {
  if (!proof?.length || proof.length > 256 * 1024 || inputs.length > MAX_INPUTS || !outputs.length || outputs.length > MAX_OUTPUTS) return false;
  if ([...inputs.flatMap(i => [i.owner, i.value]), ...outputs].some(v => !HEX32.test(v || ''))) return false;
  if (![mint, burn].every(v => Number.isSafeInteger(v) && v >= 0 && v <= MAX_AMOUNT)) return false;
  return run((x, put) => x.shy_transfer_verify(put(proof), proof.length, put(hexes(inputs.map(i => i.owner))), put(hexes(inputs.map(i => i.value))), inputs.length,
    put(hexes(outputs)), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length) === 1);
}

/** A spend secret's point (tests); devices compute their own. */
function notePoint(secretHex) {
  return run((x, put, get) => { const o = put(Buffer.alloc(32)); x.shy_note_point(put(Buffer.from(secretHex, 'hex')), o); return get(o, 32).toString('hex'); });
}

/** A transfer proof (tests and issuers; devices prove natively).
 *  inputs: [{secretHex, tagHex, amount, blindHex}], outputs: [{amount, blindHex}]. */
function proveTransfer(inputs, outputs, mint, burn, msg) {
  const u64 = v => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const ins = Buffer.concat(inputs.map(i => Buffer.concat([Buffer.from(i.secretHex, 'hex'), Buffer.from(i.tagHex, 'hex'), u64(i.amount), Buffer.from(i.blindHex, 'hex')])));
  const outs = Buffer.concat(outputs.map(o => Buffer.concat([u64(o.amount), Buffer.from(o.blindHex, 'hex')])));
  return run((x, put, get) => {
    const r = x.shy_transfer_prove(put(ins), inputs.length, put(outs), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length, put(require('node:crypto').randomBytes(32)));
    const n = new DataView(x.memory.buffer).getUint32(r, true);
    if (!n) throw new Error('invalid transfer');
    return get(r + 4, n);
  });
}

module.exports = { noteOwner, noteValue, verifyTransfer, notePoint, proveTransfer, MAX_INPUTS, MAX_OUTPUTS, MAX_AMOUNT };
