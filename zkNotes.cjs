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

/** Whether proof shows the holder of every owner (hex, in input order) consents to msg. */
function verifySpend(proof, owners, msg) {
  if (!proof?.length || proof.length > 256 * 1024 || !owners.length || owners.length > MAX_INPUTS || owners.some(o => !HEX32.test(o))) return false;
  return run((x, put) => x.shy_note_verify(put(proof), proof.length, put(Buffer.from(owners.join(''), 'hex')), owners.length, put(msg), msg.length) === 1);
}

/** A spend secret's point (tests); devices compute their own. */
function notePoint(secretHex) {
  return run((x, put, get) => { const o = put(Buffer.alloc(32)); x.shy_note_point(put(Buffer.from(secretHex, 'hex')), o); return get(o, 32).toString('hex'); });
}

/** A spend proof (tests); devices prove natively. inputs: [{secretHex, tagHex}]. */
function proveSpend(inputs, msg) {
  return run((x, put, get) => {
    const r = x.shy_note_prove(put(Buffer.from(inputs.map(i => i.secretHex).join(''), 'hex')), put(Buffer.from(inputs.map(i => i.tagHex).join(''), 'hex')), inputs.length, put(msg), msg.length, put(require('node:crypto').randomBytes(32)));
    const n = new DataView(x.memory.buffer).getUint32(r, true);
    if (!n) throw new Error('invalid spend');
    return get(r + 4, n);
  });
}

module.exports = { noteOwner, verifySpend, notePoint, proveSpend, MAX_INPUTS };
