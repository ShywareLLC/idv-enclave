const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const { createAuditChain, recomputeHead, headMessage } = require("./auditChain.cjs");

const key = crypto.generateKeyPairSync("ml-dsa-65");

test("the bucket's records reproduce the signed head, and any edit or deletion doesn't", async () => {
  const bucket = new Map();
  const chain = createAuditChain(new Database(":memory:"), {
    privateKey: key.privateKey,
    put: async ({ objectName, body, opcMeta }) => { bucket.set(objectName, { objectName, body, seq: Number(opcMeta["chain-seq"]) }); },
  });
  await Promise.all([chain.append("a.json", "{\"x\":1}"), chain.append("b.json", "{\"x\":2}"), chain.append("c.json", "{\"x\":3}")]);
  const head = chain.head();
  assert.equal(head.seq, 3);
  assert.ok(crypto.verify(null, Buffer.from(headMessage(head.seq, head.head, head.at)), key.publicKey, Buffer.from(head.signature, "hex")));
  assert.deepEqual(recomputeHead([...bucket.values()]), { seq: 3, head: head.head });

  const edited = [...bucket.values()].map((o) => o.objectName === "b.json" ? { ...o, body: Buffer.from("{\"x\":9}") } : o);
  assert.notEqual(recomputeHead(edited).head, head.head);
  assert.throws(() => recomputeHead([...bucket.values()].filter((o) => o.objectName !== "b.json")), /gap/);
});

test("a write that fails still takes its place in the chain, so it shows as a gap", async () => {
  let fail = true;
  const errors = [];
  const chain = createAuditChain(new Database(":memory:"), {
    privateKey: key.privateKey,
    put: async () => { if (fail) throw new Error("bucket down"); },
    onError: (e) => errors.push(e.message),
  });
  await chain.append("a.json", "1");
  fail = false;
  await chain.append("b.json", "2");
  assert.equal(chain.head().seq, 2);
  assert.equal((await chain.append("c.json", "3")).written, true);
  assert.deepEqual(errors, ["bucket down"]);
});
