// A hash chain over everything the enclave writes to its audit bucket, so the
// bucket is tamper-evident without locking its retention rule.
//
// Each record extends the chain: head_n = sha256("shyware-audit-chain-v1" \n
// head_{n-1} \n n \n object name \n sha256(body)), from a genesis head of 64
// zeros. The record's sequence number and both heads ride in the object's own
// metadata (opc-meta-chain-seq / -chain-prev / -chain-head), so the bucket
// alone is enough to recompute the chain. GET /audit-log/head returns the
// latest head signed with the enclave's ML-DSA-65 key; the TSA witness
// (core cmd/tsa-witness, --enclave-head-url) timestamps each new head with a
// public time-stamp authority and pushes it off the host and out of this
// cloud account. Editing, deleting or reordering any record written before a
// witnessed head then no longer reproduces that head.
//
// The head reveals how many audit records exist and when the last was
// written, not what they say.

const crypto = require("node:crypto");

const GENESIS = "0".repeat(64);
const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");

function link(prevHead, seq, objectName, bodySha) {
  return sha256(["shyware-audit-chain-v1", prevHead, String(seq), objectName, bodySha].join("\n"));
}

function headMessage(seq, head, at) {
  return ["shyware-audit-head-v1", String(seq), head, at].join("\n");
}

/// `put({ objectName, body, contentType, opcMeta })` writes one object.
function createAuditChain(db, { privateKey, put, now = () => Date.now(), onError = (e) => console.error("audit write error:", e.message) }) {
  db.exec("CREATE TABLE IF NOT EXISTS audit_chain (seq INTEGER PRIMARY KEY, object_name TEXT NOT NULL, body_sha256 TEXT NOT NULL, head TEXT NOT NULL, at TEXT NOT NULL)");
  const last = db.prepare("SELECT seq, head, at FROM audit_chain ORDER BY seq DESC LIMIT 1");
  const insert = db.prepare("INSERT INTO audit_chain (seq, object_name, body_sha256, head, at) VALUES (?, ?, ?, ?, ?)");
  // better-sqlite3 is synchronous: numbering and linking happen in one
  // uninterrupted step, so concurrent requests can't fork the chain.
  const extend = db.transaction((objectName, bodySha, at) => {
    const prev = last.get();
    const seq = (prev?.seq ?? 0) + 1;
    const prevHead = prev?.head ?? GENESIS;
    const head = link(prevHead, seq, objectName, bodySha);
    insert.run(seq, objectName, bodySha, head, at);
    return { seq, prevHead, head };
  });

  /// Appends one record; resolves { seq, head, written }. Never throws: an audit
  /// write must not fail the request it records.
  async function append(objectName, body, contentType = "application/json") {
    const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
    let entry;
    try {
      entry = extend(objectName, sha256(bytes), new Date(now()).toISOString());
      await put({ objectName, body: bytes, contentType,
        opcMeta: { "chain-seq": String(entry.seq), "chain-prev": entry.prevHead, "chain-head": entry.head } });
      return { ...entry, written: true };
    } catch (err) {
      // The chain keeps the entry: a write that didn't land shows as a gap.
      onError(err);
      return { ...entry, written: false };
    }
  }

  function head() {
    const row = last.get() ?? { seq: 0, head: GENESIS, at: new Date(0).toISOString() };
    const signature = crypto.sign(null, Buffer.from(headMessage(row.seq, row.head, row.at), "utf8"), privateKey).toString("hex");
    return { seq: row.seq, head: row.head, at: row.at, signature };
  }

  return { append, head };
}

/// Recomputes the chain from bucket objects ({ objectName, body, seq }) and
/// returns the head after the last one; throws on a gap.
function recomputeHead(objects) {
  let head = GENESIS;
  const sorted = [...objects].sort((a, b) => a.seq - b.seq);
  sorted.forEach((o, i) => {
    if (o.seq !== i + 1) throw new Error(`audit chain gap at ${i + 1}`);
    head = link(head, o.seq, o.objectName, sha256(o.body));
  });
  return { seq: sorted.length, head };
}

module.exports = { createAuditChain, recomputeHead, headMessage, GENESIS };
