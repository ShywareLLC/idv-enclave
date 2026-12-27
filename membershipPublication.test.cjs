const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const pq = require("./pqKey.cjs");
const M = require("./membershipPublication.cjs");

const authority = crypto.generateKeyPairSync("ml-dsa-65");
const ra = crypto.generateKeyPairSync("ml-dsa-65");
const beacon = "c".repeat(64);
const scope = "dao/membership/registry";

// A canonical commitment: 8 u32 LE, each below KoalaBear's modulus.
function commitment(seed) {
  const b = crypto.createHash("sha256").update("c:" + seed).digest();
  for (let i = 0; i < 32; i += 4) b.writeUInt32LE(b.readUInt32LE(i) % 0x7f000001, i);
  return b.toString("hex");
}

function envelope(op, who, c, nonce = crypto.randomBytes(32).toString("hex")) {
  const device = crypto.generateKeyPairSync("ml-dsa-65");
  const pub = pq.rawPublicHex(device.publicKey);
  const identity = crypto.createHash("sha256").update("id:" + who).digest("hex");
  return { op, data: { scoping_id: "registry", commitment: c, voter_pub_key: pub, identity_hash: identity, submission_nonce: nonce, beacon_block_hash: beacon, beacon_block_height: 1,
    voter_sig: crypto.sign(null, Buffer.from(M.registrationMessage(op, nonce, c)), device.privateKey).toString("base64"),
    idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(pub + scope + identity).digest(), authority.privateKey).toString("base64") } };
}

const build = (snapshot, submissions, reconcileKey = ra.publicKey) => M.buildMembershipRelease({ snapshot, submissions, authorityPublicKey: authority.publicKey,
  authorityPrivateKey: authority.privateKey, reconcileKey, beacons: { 1: beacon }, enrollmentScope: scope });
const empty = { root: "e".repeat(64), leaves: [], members: [] };
const rejects = (fn, code) => assert.throws(fn, (e) => M.admissionFailureCode(e) === code && Number.isInteger(e.submissionIndex));

test("registrations become two independently sorted lists of equal length", () => {
  const a = envelope("register", "alice", commitment("a")), b = envelope("register", "bob", commitment("b"));
  const release = build(empty, [a, b]);
  assert.equal(release.contract, M.CONTRACT);
  assert.equal(release.expected_root, empty.root);
  assert.deepEqual(release.commitments, [a.data.commitment, b.data.commitment].sort());
  assert.deepEqual(release.members, [a.data.identity_hash, b.data.identity_hash].sort());
  assert.equal(release.replacements, undefined);
  const signed = M.signMembershipRelease(release, authority.privateKey);
  assert.equal(signed.type, 16);
  const digest = crypto.createHash("sha256").update(M.CONTRACT + "\0").update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, digest, authority.publicKey, Buffer.from(signed.signature, "base64")));
});

test("the gate refuses what the chain would", () => {
  const a = envelope("register", "alice", commitment("a"));
  const state = { root: empty.root, leaves: [a.data.commitment], members: [a.data.identity_hash] };
  rejects(() => build(state, [envelope("register", "alice", commitment("a2"))]), "already_registered");
  rejects(() => build(state, [envelope("register", "carol", a.data.commitment)]), "duplicate_commitment");
  rejects(() => build(empty, [envelope("register", "dan", commitment("d")), envelope("register", "dan", commitment("d2"))]), "already_registered");
  rejects(() => build(empty, [envelope("register", "erin", "ff".repeat(32))]), "invalid_commitment");
  const forged = envelope("register", "frank", commitment("f"));
  forged.data.commitment = commitment("f-other");
  rejects(() => build(empty, [forged]), "invalid_device_signature");
  const unenrolled = envelope("register", "gina", commitment("g"));
  unenrolled.data.identity_hash = "1".repeat(64);
  rejects(() => build(empty, [unenrolled]), "invalid_enrollment_signature");
  const stale = envelope("register", "hal", commitment("h"));
  stale.data.beacon_block_height = 2;
  rejects(() => build(empty, [stale]), "invalid_or_expired_beacon");
});

test("a replacement needs the reconciling authority's approval, and the gate adds its own", () => {
  const old = commitment("bob-old"), next = commitment("bob-new");
  const first = envelope("register", "bob", old);
  const state = { root: empty.root, leaves: [old], members: [first.data.identity_hash] };
  const payload = M.replacePayload(old, next);
  const approve = (key) => ({ payload, reconciliation_signature: crypto.sign(null, M.replaceDigest(M.REPLACE, payload), key).toString("base64") });
  const replace = envelope("replace", "bob", next);
  replace.data.replacement = approve(ra.privateKey);
  const release = build(state, [replace]);
  assert.deepEqual(release.commitments, []);
  assert.deepEqual(release.members, []);
  assert.equal(release.replacements.length, 1);
  const r = release.replacements[0];
  assert.equal(r.old, old);
  assert.equal(r.new, next);
  assert.ok(crypto.verify(null, M.replaceDigest(M.REPLACE + "-identity", payload), authority.publicKey, Buffer.from(r.recovery.identity_signature, "base64")));

  const byGate = envelope("replace", "bob", next);
  byGate.data.replacement = approve(authority.privateKey);
  rejects(() => build(state, [byGate]), "invalid_replacement");
  rejects(() => build(state, [replace], null), "invalid_replacement");
  const stranger = envelope("replace", "mallory", next);
  stranger.data.replacement = approve(ra.privateKey);
  rejects(() => build(state, [stranger]), "not_registered");
  const elsewhere = envelope("replace", "bob", commitment("bob-other"));
  elsewhere.data.replacement = approve(ra.privateKey);
  rejects(() => build(state, [elsewhere]), "invalid_replacement");
});
