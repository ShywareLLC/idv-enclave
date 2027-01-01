"use strict";
const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const pq = require("./pqKey.cjs");
const B = require("./deviceBindings.cjs");
const M = require("./membershipPublication.cjs");

const relay = crypto.generateKeyPairSync("ml-dsa-65");
const gate = crypto.generateKeyPairSync("ml-dsa-65");
const keys = { community: relay.publicKey };
const sign = (statement, key = relay.privateKey) => {
  const raw = JSON.stringify(statement);
  return { statement: raw, sig: crypto.sign(null, crypto.createHash("sha256").update(raw).digest(), key).toString("base64") };
};
const now = Date.now(), t = Math.floor(now / 1000);
const KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

test("only the ledger's relay key, for the named op, in time", () => {
  const ok = sign({ contract: B.CONTRACT, op: "status", ledger: "community", tenant: "keybox", key_id: KEY, issued_at: t });
  assert.equal(B.relayStatement(keys, ok.statement, ok.sig, "status", now).key_id, KEY);
  assert.throws(() => B.relayStatement(keys, ok.statement, ok.sig, "suspend", now), /Invalid statement/);
  const forged = sign({ contract: B.CONTRACT, op: "status", ledger: "community", tenant: "keybox", key_id: KEY, issued_at: t }, gate.privateKey);
  assert.throws(() => B.relayStatement(keys, forged.statement, forged.sig, "status", now), /Not the relay's statement/);
  const old = sign({ contract: B.CONTRACT, op: "status", ledger: "community", tenant: "keybox", key_id: KEY, issued_at: t - 600 });
  assert.throws(() => B.relayStatement(keys, old.statement, old.sig, "status", now), /Stale/);
  const other = sign({ contract: B.CONTRACT, op: "status", ledger: "thumbprint", tenant: "thumbprint", key_id: KEY, issued_at: t });
  assert.throws(() => B.relayStatement(keys, other.statement, other.sig, "status", now), /No device memory key/);
  const owner = sign({ contract: B.CONTRACT, op: "suspend", ledger: "community", tenant: "keybox", key_id: KEY, reason: "owner", issued_at: t });
  assert.throws(() => B.relayStatement(keys, owner.statement, owner.sig, "suspend", now), /Unknown suspension reason/, "the relay can't speak for the person");
  const token = sign({ contract: B.CONTRACT, op: "key", ledger: "community", tenant: "keybox", key_id: KEY, expires_at: t + 300 });
  assert.equal(B.relayStatement(keys, token.statement, token.sig, "key", now).op, "key");
  const long = sign({ contract: B.CONTRACT, op: "key", ledger: "community", tenant: "keybox", key_id: KEY, expires_at: t + 3600 });
  assert.throws(() => B.relayStatement(keys, long.statement, long.sig, "key", now), /Stale/);
  assert.equal(pq.PUB_HEX.test(relay.publicKey.export({ format: "raw-public" }).toString("hex")), true);
});

test("one binding per key; status follows the ledger; a trip suspends the bound leaf", () => {
  const db = new Database(":memory:");
  const store = B.install(db);
  const C = "1".repeat(64), D = "2".repeat(64);
  assert.equal(store.bind("community", "keybox", KEY, C), true);
  assert.equal(store.bind("community", "keybox", KEY, C), true, "binding again is a no-op");
  assert.equal(store.bind("community", "keybox", KEY, D), false, "a key binds to one registration");
  const binding = store.get("community", "keybox", KEY);
  let snapshot = { root: "a".repeat(64), leaves: [C, D], members: ["3".repeat(64), "4".repeat(64)] };
  assert.deepEqual(B.keyStatus(binding, snapshot), { bound: true, suspended: false, reinstated: false });
  assert.deepEqual(B.keyStatus(null, snapshot), { bound: false, suspended: false, reinstated: false });

  const tx = M.signMembershipSuspension(M.buildDeviceSuspension({ snapshot, commitment: binding.commitment, reason: "tripwire" }), gate.privateKey);
  assert.deepEqual(tx.data, { contract: M.SUSPEND_CONTRACT, expected_root: snapshot.root, commitments: [C], reason: "tripwire" });
  assert.throws(() => M.buildDeviceSuspension({ snapshot, commitment: C, reason: "owner" }), /Unknown suspension reason/);

  snapshot = { root: "b".repeat(64), leaves: [M.SUSPENDED_LEAF, D], suspended: [C], members: snapshot.members };
  assert.deepEqual(B.keyStatus(store.get("community", "keybox", KEY), snapshot), { bound: true, suspended: true, reinstated: false });
  assert.throws(() => M.buildDeviceSuspension({ snapshot, commitment: C, reason: "tripwire" }), /Already suspended/);

  store.markReinstated("community", "keybox", [C]);
  snapshot = { root: "c".repeat(64), leaves: [C, D], members: snapshot.members };
  assert.deepEqual(B.keyStatus(store.get("community", "keybox", KEY), snapshot), { bound: true, suspended: false, reinstated: true });
});
