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
  const C = "1".repeat(64), D = "2".repeat(64), MC = "3".repeat(64);
  assert.equal(store.bind("community", "keybox", KEY, C, MC), true);
  assert.equal(store.bind("community", "keybox", KEY, C, MC), true, "binding again is a no-op");
  assert.equal(store.bind("community", "keybox", KEY, D, "5".repeat(64)), false, "a key binds to one registration");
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

test("a binding made while registering counts once its registration is published by the same person", () => {
  const db = new Database(":memory:");
  const store = B.install(db);
  const C = "1".repeat(64), D = "2".repeat(64), mine = "3".repeat(64), theirs = "4".repeat(64);
  assert.equal(store.bind("community", "keybox", KEY, C, mine, { published: false }), true);
  const before = { root: "a".repeat(64), leaves: [], members: [] };
  assert.deepEqual(B.keyStatus(store.get("community", "keybox", KEY), before), { bound: false, pending: true, suspended: false, reinstated: false }, "pending: refused by the relay except for the registration that publishes it");
  // The registration was refused: the key isn't stranded on a leaf that never lands.
  assert.equal(store.bind("community", "keybox", KEY, D, mine, { published: B.published(store.get("community", "keybox", KEY), before) }), true);
  const after = { root: "b".repeat(64), leaves: [D], members: [mine] };
  assert.deepEqual(B.keyStatus(store.get("community", "keybox", KEY), after), { bound: true, suspended: false, reinstated: false });
  // Published, it can't be moved.
  assert.equal(store.bind("community", "keybox", KEY, C, mine, { published: B.published(store.get("community", "keybox", KEY), after) }), false);
  // A key bound to someone else's leaf never counts.
  const OTHER = "other-key-0123456789";
  store.bind("community", "keybox", OTHER, D, theirs, { published: false });
  assert.deepEqual(B.keyStatus(store.get("community", "keybox", OTHER), after), { bound: false, suspended: false, reinstated: false }, "not pending either: that leaf is already someone else's");
});

test("the ingress's status key asks a key's status and signs nothing else", () => {
  const ingress = crypto.generateKeyPairSync("ml-dsa-65");
  const roleKeys = { community: [{ key: relay.publicKey, ops: null }, { key: ingress.publicKey, ops: new Set(["status"]) }] };
  const status = sign({ contract: B.CONTRACT, op: "status", ledger: "community", tenant: "keybox", key_id: KEY, issued_at: t }, ingress.privateKey);
  assert.equal(B.relayStatement(roleKeys, status.statement, status.sig, "status", now).key_id, KEY);
  const suspend = sign({ contract: B.CONTRACT, op: "suspend", ledger: "community", tenant: "keybox", key_id: KEY, reason: "tripwire", issued_at: t }, ingress.privateKey);
  assert.throws(() => B.relayStatement(roleKeys, suspend.statement, suspend.sig, "suspend", now), /Not the relay's statement/);
  const token = sign({ contract: B.CONTRACT, op: "key", ledger: "community", tenant: "keybox", key_id: KEY, expires_at: t + 300 }, ingress.privateKey);
  assert.throws(() => B.relayStatement(roleKeys, token.statement, token.sig, "key", now), /Not the relay's statement/);
  const authority = sign({ contract: B.CONTRACT, op: "suspend", ledger: "community", tenant: "keybox", key_id: KEY, reason: "tripwire", issued_at: t });
  assert.equal(B.relayStatement(roleKeys, authority.statement, authority.sig, "suspend", now).reason, "tripwire");
});
