const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const { keyAttestationMessage, keyRequestMessage, ballotKeyRequestMessage, delegateRequestMessage, verifySignature, hmacHex, installVoteShareRoutes } = require("./voteShareGrants.cjs");

const enclave = crypto.generateKeyPairSync("ml-dsa-65");
const enclavePub = require('./pqKey.cjs').rawPublicHex(enclave.publicKey);
const ENROLL_SECRET = "5e".repeat(32);
const COMMITMENT = crypto.createHash("sha256").update(Buffer.from(ENROLL_SECRET, "hex")).digest("hex");
require("./identityHash.cjs").configureIdentityHash(Buffer.alloc(32, 7));
const devicePub = require('./pqKey.cjs').rawPublicHex(crypto.generateKeyPairSync("ml-dsa-65").publicKey);

function setup(extra = {}) {
  const routes = {};
  const app = { post: (p, h) => { routes[p] = h; } };
  const logged = [];
  installVoteShareRoutes(app, {
    db: new Database(":memory:"),
    privateKey: enclave.privateKey,
    checkDiditSession: async (id) => ({ status: id.startsWith("declined") ? "Declined" : "Approved", uid: "alice",
      vendor_data: JSON.stringify({ userId: "alice", device_commitment: COMMITMENT }),
      id_verification: { document_type: "P", country: "USA", document_number: "X123" } }),
    firebaseUidOf: (d) => d.uid,
    documentKeyOf: (d) => `${d.id_verification.document_type}:${d.id_verification.country}:${d.id_verification.document_number}`,
    log: async (r) => logged.push(r),
    logAttest: async (r) => logged.push(r),
    ...extra
  });
  const call = async (p, body) => {
    let status = 200, payload;
    const res = { set() {}, status(s) { status = s; return this; }, json(b) { payload = b; return this; } };
    await routes[p]({ body }, res);
    return { status, body: payload };
  };
  return { call, logged };
}

function keyRequest(enrolled, { userId = "alice", pub = devicePub, timestamp = new Date().toISOString(), secret = enrolled.secret_hex } = {}) {
  return { user_id: userId, device_id: enrolled.device_id, pub_key: pub, timestamp,
    mac: hmacHex(secret, keyRequestMessage(userId, enrolled.device_id, pub, timestamp)) };
}

test("a verification enrolls one device, once; the session is useless after that", async () => {
  const { call } = setup();
  assert.equal((await call("/device-secret/enroll", { session_id: "declined-1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).status, 403);
  assert.equal((await call("/device-secret/enroll", { session_id: "s1", user_id: "bob", enrollment_secret: ENROLL_SECRET })).status, 403, "alice's verification can't enroll bob");
  const first = await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET });
  assert.equal(first.status, 200);
  assert.match(first.body.secret_hex, /^[0-9a-f]{64}$/);
  const again = await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET });
  assert.equal(again.status, 409, "whoever learns the session id later gets nothing");
});

test("only the enrolled device's secret gets its key vouched for", async () => {
  const { call, logged } = setup();
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  const ok = await call("/vote-share/attest-key", keyRequest(enrolled));
  assert.equal(ok.status, 200);
  assert.equal(verifySignature(enclavePub, keyAttestationMessage("alice", devicePub), ok.body.key_attestation_sig), true);
  assert.equal((await call("/vote-share/attest-key", keyRequest(enrolled, { secret: "11".repeat(32) }))).status, 403, "wrong secret");
  assert.equal((await call("/vote-share/attest-key", keyRequest(enrolled, { userId: "bob" }))).status, 403, "another account");
  const stale = new Date(Date.now() - 3600e3).toISOString();
  assert.equal((await call("/vote-share/attest-key", keyRequest(enrolled, { timestamp: stale }))).status, 400, "replayed request");
  assert.ok(logged.every((r) => !("session_id" in r) && !("secret_hex" in r)), "neither the session nor the secret is logged");
});

test("ballot keys need the enrolled device and its identity key, never a session id", async () => {
  const { call, logged } = setup();
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  assert.match(enrolled.identity_key_hex, /^[0-9a-f]{64}$/);
  const ballot = ({ secret = enrolled.secret_hex, identityKey = enrolled.identity_key_hex, poll = "poll-1" } = {}) => {
    const timestamp = new Date().toISOString();
    return { user_id: "alice", device_id: enrolled.device_id, voter_pub_key: devicePub, poll_id: poll, timestamp, identity_key: identityKey,
      mac: hmacHex(secret, ballotKeyRequestMessage("alice", enrolled.device_id, devicePub, poll, timestamp)) };
  };
  const ok = await call("/attest", ballot());
  assert.equal(ok.status, 200);
  const expected = require("./identityHash.cjs").identityHashOf("P:USA:X123", "poll-1");
  assert.notEqual(expected, crypto.createHash("sha256").update("P:USA:X123poll-1").digest("hex"), "not the plain v1 hash anyone could recompute");
  assert.equal(ok.body.identity_hash, expected, "the same identity_hash as the session-based attest computed");
  const digest = crypto.createHash("sha256").update(devicePub + "poll-1" + expected).digest();
  assert.equal(crypto.verify(null, digest, enclave.publicKey, Buffer.from(ok.body.idv_attestation_sig, "hex")), true, "what the chain verifies");
  assert.equal((await call("/attest", { session_id: "s1", voter_pub_key: devicePub, poll_id: "poll-1" })).status, 400, "a session id alone");
  assert.equal((await call("/attest", ballot({ secret: "22".repeat(32) }))).status, 403, "without the device secret");
  assert.equal((await call("/attest", ballot({ identityKey: "33".repeat(32) }))).status, 403, "without the identity key");
  assert.ok(!JSON.stringify(logged).includes("X123"), "the document number is never logged");
});

test("only the device holding the pre-scan secret can enroll with a session, whoever else knows its id", async () => {
  const { call } = setup();
  const other = await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: "77".repeat(32) });
  assert.equal(other.status, 403);
  assert.equal(other.body.code, "commitment_mismatch");
  const noSecret = await call("/device-secret/enroll", { session_id: "s1", user_id: "alice" });
  assert.equal(noSecret.status, 400, "no secret at all");
  assert.match(noSecret.body.error, /enrollment_secret missing/);
  assert.equal((await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).status, 200,
    "a failed attempt doesn't burn the session for its owner");
});

test("an approved browser borrows the phone's verification until the approval ends, and no further", async () => {
  let clock = Date.now();
  const routes = {};
  const app = { post: (p, h) => { routes[p] = h; } };
  installVoteShareRoutes(app, {
    db: new Database(":memory:"), privateKey: enclave.privateKey, now: () => clock,
    checkDiditSession: async () => ({ status: "Approved", uid: "alice",
      vendor_data: JSON.stringify({ device_commitment: COMMITMENT }),
      id_verification: { document_type: "P", country: "USA", document_number: "X123" } }),
    firebaseUidOf: (d) => d.uid,
    documentKeyOf: (d) => `${d.id_verification.document_type}:${d.id_verification.country}:${d.id_verification.document_number}`,
  });
  const call = async (p, body) => {
    let status = 200, payload;
    const res = { set() {}, status(s) { status = s; return this; }, json(b) { payload = b; return this; } };
    await routes[p]({ body }, res);
    return { status, body: payload };
  };
  const phone = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  const delegate = (device, expiresAt, secret = device.secret_hex) => {
    const timestamp = new Date(clock).toISOString();
    return call("/device-secret/delegate", { user_id: "alice", device_id: device.device_id, identity_key: device.identity_key_hex,
      expires_at: expiresAt, timestamp, mac: hmacHex(secret, delegateRequestMessage("alice", device.device_id, expiresAt, timestamp)) });
  };
  const attest = (device, pub, poll) => {
    const timestamp = new Date(clock).toISOString();
    return call("/attest", { user_id: "alice", device_id: device.device_id, voter_pub_key: pub, poll_id: poll, timestamp,
      identity_key: device.identity_key_hex, mac: hmacHex(device.secret_hex, ballotKeyRequestMessage("alice", device.device_id, pub, poll, timestamp)) });
  };
  const hour = new Date(clock + 60 * 60 * 1000).toISOString();
  assert.equal((await delegate(phone, new Date(clock + 2 * 60 * 60 * 1000).toISOString())).status, 400, "no longer than an hour");
  assert.equal((await delegate(phone, hour, "11".repeat(32))).status, 403, "only the phone's secret vouches");
  const browser = await delegate(phone, hour);
  assert.equal(browser.status, 200);
  assert.notEqual(browser.body.device_id, phone.device_id);

  const browserPub = "ab".repeat(1952), phonePub = "cd".repeat(1952);
  const fromBrowser = await attest(browser.body, browserPub, "poll-1");
  const fromPhone = await attest(phone, phonePub, "poll-1");
  assert.equal(fromBrowser.status, 200);
  assert.equal(fromBrowser.body.identity_hash, fromPhone.body.identity_hash, "the same person: one ballot per poll, whichever device casts it");

  assert.equal((await delegate(browser.body, hour)).status, 403, "a browser can't vouch for another");
  const keyTs = new Date(clock).toISOString();
  assert.equal((await call("/vote-share/attest-key", { user_id: "alice", device_id: browser.body.device_id, pub_key: devicePub, timestamp: keyTs,
    mac: hmacHex(browser.body.secret_hex, keyRequestMessage("alice", browser.body.device_id, devicePub, keyTs)) })).status, 403, "grants stay the phone's");

  clock += 61 * 60 * 1000;
  assert.equal((await attest(browser.body, browserPub, "poll-2")).status, 403, "ended with the approval");
  assert.equal((await attest(phone, phonePub, "poll-2")).status, 200, "the phone's own credential doesn't expire");
});

function attestBody(enrolled, scope, extra = {}) {
  const timestamp = new Date().toISOString();
  return { user_id: "alice", device_id: enrolled.device_id, voter_pub_key: devicePub, poll_id: scope, timestamp,
    mac: hmacHex(enrolled.secret_hex, ballotKeyRequestMessage("alice", enrolled.device_id, devicePub, scope, timestamp)),
    identity_key: enrolled.identity_key_hex, ...extra };
}

test("a ledger scope is attested only where the tenant's provider allows it", async () => {
  const providers = { "vaults-biz": "didit", keybox: "wallet" };
  const { call } = setup({ checkScope: async (scope, body) => (!scope.includes("/") ? null
    : body.ledger === "community" && providers[scope.split("/")[0]] === "didit" ? null : "This tenant does not use Didit identity") });
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  const ok = await call("/attest", attestBody(enrolled, "vaults-biz/store/vault-1", { ledger: "community" }));
  assert.equal(ok.status, 200);
  const digest = crypto.createHash("sha256").update(devicePub + "vaults-biz/store/vault-1" + ok.body.identity_hash).digest();
  assert.ok(crypto.verify(null, digest, enclave.publicKey, Buffer.from(ok.body.idv_attestation_sig, "hex")), "the statement the two-list gate verifies");
  assert.equal((await call("/attest", attestBody(enrolled, "keybox/store/vault-1", { ledger: "community" }))).status, 403, "a wallet tenant");
  assert.equal((await call("/attest", attestBody(enrolled, "vaults-biz/store/vault-1"))).status, 403, "no ledger named");
  assert.equal((await call("/attest", attestBody(enrolled, "POLL-1"))).status, 200, "voting polls unchanged");
});

test("without a scope policy, slash scopes are refused and polls still attest", async () => {
  const { call } = setup();
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  assert.equal((await call("/attest", attestBody(enrolled, "vaults-biz/store/vault-1", { ledger: "community" }))).status, 403);
  assert.equal((await call("/attest", attestBody(enrolled, "POLL-1"))).status, 200);
});

test("a ballot key is ML-DSA-65: the MAC covers it, the enclave signs it with its own ML-DSA-65 key, and an Ed25519 key is refused", async () => {
  const { call } = setup();
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  const ballot = (key = devicePub, macKey = key) => {
    const timestamp = new Date().toISOString();
    return { user_id: "alice", device_id: enrolled.device_id, voter_pub_key: key, poll_id: "poll-1", timestamp,
      identity_key: enrolled.identity_key_hex, mac: hmacHex(enrolled.secret_hex, ballotKeyRequestMessage("alice", enrolled.device_id, macKey, "poll-1", timestamp)) };
  };
  const ok = await call("/attest", ballot());
  assert.equal(ok.status, 200);
  assert.equal(ok.body.idv_attestation_sig_pq, undefined);
  const digest = crypto.createHash("sha256").update(devicePub + "poll-1" + ok.body.identity_hash).digest();
  assert.equal(crypto.verify(null, digest, enclave.publicKey, Buffer.from(ok.body.idv_attestation_sig, "hex")), true);
  const other = require("./pqKey.cjs").rawPublicHex(crypto.generateKeyPairSync("ml-dsa-65").publicKey);
  assert.equal((await call("/attest", ballot(other, devicePub))).status, 403, "a key swapped after the device MACed its own");
  const ed = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  assert.equal((await call("/attest", ballot(ed))).status, 400, "an Ed25519 ballot key");
});

test("a channel enrolls one stream: each stream_nonce gives its own identity hash", async () => {
  const { call } = setup({ checkScope: async () => null });
  const enrolled = (await call("/device-secret/enroll", { session_id: "s1", user_id: "alice", enrollment_secret: ENROLL_SECRET })).body;
  const scope = "pass/cam/live";
  const s1 = await call("/attest", attestBody(enrolled, scope, { stream_nonce: "a1".repeat(32) }));
  const s2 = await call("/attest", attestBody(enrolled, scope, { stream_nonce: "b2".repeat(32) }));
  assert.equal(s1.status, 200);
  assert.notEqual(s1.body.identity_hash, s2.body.identity_hash, "one creator's streams are unlinkable");
  const digest = crypto.createHash("sha256").update(devicePub + scope + s1.body.identity_hash + ":entry:" + "a1".repeat(32)).digest();
  assert.ok(crypto.verify(null, digest, enclave.publicKey, Buffer.from(s1.body.idv_attestation_sig, "hex")));
  assert.equal((await call("/attest", attestBody(enrolled, scope))).status, 400, "a channel needs a stream nonce");
  assert.equal((await call("/attest", attestBody(enrolled, "pass/store/b", { stream_nonce: "a1".repeat(32) }))).status, 400, "only cam takes one");
});
