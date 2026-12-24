"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const g = require("./voteShareGrants.cjs");
const enclave = crypto.generateKeyPairSync("ed25519");
require("./identityHash.cjs").configureIdentityHash(enclave.privateKey);
const { identityHashOf } = require("./identityHash.cjs");
const { tenantDevice, credentialIsTheirs, createChallengeStore, CHALLENGE_TTL_MS } = require("./identusAdmission.cjs");

const NOW = Date.parse("2026-12-20T15:00:00Z");
const SECRET = "1".repeat(64), IDKEY = "2".repeat(64), PUB = "3".repeat(64), DEVICE = "00000000-0000-4000-8000-000000000001";
const SCOPE = "bigglom/voting/p1";

function dbWith(userId, documentKey = "P:USA:X123") {
  const db = new Database(":memory:");
  g.installVoteShareRoutes({ post() {}, get() {}, options() {} }, { db, privateKey: enclave.privateKey });
  db.prepare("INSERT INTO device_secrets(device_id, firebase_uid, secret_hex, created_at, document_ct) VALUES (?,?,?,?,?)")
    .run(DEVICE, userId, SECRET, new Date(NOW).toISOString(), g.sealDocument(IDKEY, documentKey));
  return db;
}
function body(userId, over = {}) {
  const timestamp = new Date(NOW).toISOString();
  const mac = g.hmacHex(SECRET, g.ballotKeyRequestMessage(userId, DEVICE, PUB, over.scope ?? SCOPE, timestamp));
  return { user_id: userId, device_id: DEVICE, voter_pub_key: PUB, scope: SCOPE, timestamp, mac, identity_key: IDKEY, ...over };
}

test("a device Didit-enrolled for this tenant yields the person's document key", () => {
  const db = dbWith("bigglom:u1");
  assert.equal(tenantDevice(db, "bigglom", body("bigglom:u1"), NOW), "P:USA:X123");
});

test("refused: another tenant's device, a MAC for another scope, a stale request, a wrong identity key", () => {
  assert.equal(tenantDevice(dbWith("u1"), "bigglom", body("u1"), NOW), null);                       // Thumbprint's unprefixed account
  assert.equal(tenantDevice(dbWith("vaults-biz:u1"), "bigglom", body("vaults-biz:u1"), NOW), null);
  const db = dbWith("bigglom:u1");
  const other = body("bigglom:u1", { scope: "bigglom/voting/p2" });
  assert.equal(tenantDevice(db, "bigglom", { ...other, scope: SCOPE }, NOW), null);
  assert.equal(tenantDevice(db, "bigglom", body("bigglom:u1"), NOW + g.MAX_SKEW_MS + 1000), null);
  assert.equal(tenantDevice(db, "bigglom", { ...body("bigglom:u1"), identity_key: "4".repeat(64) }, NOW), null);
});

test("the credential must carry this person's recovery-scope identity_hash", () => {
  const mine = identityHashOf("P:USA:X123", "bigglom/recovery/holder");
  assert.equal(credentialIsTheirs("P:USA:X123", "bigglom", mine), true);
  assert.equal(credentialIsTheirs("P:USA:Y999", "bigglom", mine), false);              // lent to someone else
  assert.equal(credentialIsTheirs("P:USA:X123", "keybox", mine), false);               // another tenant
  assert.equal(credentialIsTheirs("P:USA:X123", "bigglom", "nope"), false);
});

test("a challenge answers only its own tenant, scope and key, once, and expires", () => {
  let clock = NOW;
  const store = createChallengeStore(new Database(":memory:"), () => clock);
  const req = { presentationId: "p-1", tenant: "bigglom", scope: SCOPE, voterPubKey: PUB };
  store.put({ ...req, challenge: "c1" });
  assert.equal(store.get(req), "c1");
  assert.equal(store.get({ ...req, scope: "bigglom/voting/p2" }), null);
  assert.equal(store.get({ ...req, voterPubKey: "4".repeat(64) }), null);
  assert.equal(store.get({ ...req, tenant: "vaults-biz" }), null);
  store.drop("p-1");
  assert.equal(store.get(req), null);
  store.put({ ...req, challenge: "c2" });
  clock += CHALLENGE_TTL_MS + 1;
  assert.equal(store.get(req), null);
});

// A hybrid key: the device MACs the hash of its ML-DSA-65 half, so the
// post-quantum key can't be swapped (or added) on the way in.
test("a hybrid key's ML-DSA-65 half is part of the device proof", () => {
  const db = dbWith("bigglom:u1");
  const pq = require("./pqKey.cjs").rawPublicHex(crypto.generateKeyPairSync("ml-dsa-65").publicKey);
  const timestamp = new Date(NOW).toISOString();
  const mac = g.hmacHex(SECRET, g.ballotKeyRequestMessage("bigglom:u1", DEVICE, PUB, SCOPE, timestamp, pq));
  const hybrid = { user_id: "bigglom:u1", device_id: DEVICE, voter_pub_key: PUB, voter_pub_key_pq: pq, scope: SCOPE, timestamp, mac, identity_key: IDKEY };
  assert.equal(tenantDevice(db, "bigglom", hybrid, NOW), "P:USA:X123");
  const swapped = require("./pqKey.cjs").rawPublicHex(crypto.generateKeyPairSync("ml-dsa-65").publicKey);
  assert.equal(tenantDevice(db, "bigglom", { ...hybrid, voter_pub_key_pq: swapped }, NOW), null);
  assert.equal(tenantDevice(db, "bigglom", { ...body("bigglom:u1"), voter_pub_key_pq: pq }, NOW), null, "added after the MAC");
  assert.equal(tenantDevice(db, "bigglom", { ...hybrid, voter_pub_key_pq: "ab" }, NOW), null);
});
