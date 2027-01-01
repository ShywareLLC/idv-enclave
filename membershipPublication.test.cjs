const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const pq = require("./pqKey.cjs");
const M = require("./membershipPublication.cjs");

const authority = crypto.generateKeyPairSync("ml-dsa-65");
const beacon = "c".repeat(64);
const scope = (c) => `dao/membership/${c}`;

// A canonical commitment: 8 u32 LE, each below KoalaBear's modulus.
function commitment(seed) {
  const b = crypto.createHash("sha256").update("c:" + seed).digest();
  for (let i = 0; i < 32; i += 4) b.writeUInt32LE(b.readUInt32LE(i) % 0x7f000001, i);
  return b.toString("hex");
}

// As /attest: the identity hash is keyed by the person and the scope, here
// the registration's own (so a person's registrations share none).
function envelope(who, c, { nonce = crypto.randomBytes(32).toString("hex"), signedFor = c } = {}) {
  const device = crypto.generateKeyPairSync("ml-dsa-65");
  const pub = pq.rawPublicHex(device.publicKey);
  const identity = crypto.createHash("sha256").update(`id:${who}\n${scope(signedFor)}`).digest("hex");
  return { op: "register", data: { scoping_id: "registry", commitment: c, voter_pub_key: pub, identity_hash: identity, submission_nonce: nonce, beacon_block_hash: beacon, beacon_block_height: 1,
    voter_sig: crypto.sign(null, Buffer.from(M.registrationMessage("register", nonce, c)), device.privateKey).toString("base64"),
    idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(pub + scope(signedFor) + identity).digest(), authority.privateKey).toString("base64") } };
}

const build = (snapshot, submissions) => M.buildMembershipRelease({ snapshot, submissions, authorityPublicKey: authority.publicKey, beacons: { 1: beacon }, enrollmentScope: scope });
const empty = { root: "e".repeat(64), leaves: [], members: [] };
const rejects = (fn, code) => assert.throws(fn, (e) => M.admissionFailureCode(e) === code && Number.isInteger(e.submissionIndex));

test("registrations become two independently sorted lists of equal length", () => {
  const a = envelope("alice", commitment("a")), b = envelope("bob", commitment("b"));
  const release = build(empty, [a, b]);
  assert.equal(release.contract, M.CONTRACT);
  assert.equal(release.expected_root, empty.root);
  assert.deepEqual(release.commitments, [a.data.commitment, b.data.commitment].sort());
  assert.deepEqual(release.members, [a.data.identity_hash, b.data.identity_hash].sort());
  const signed = M.signMembershipRelease(release, authority.privateKey);
  assert.equal(signed.type, 16);
  const digest = crypto.createHash("sha256").update(M.CONTRACT + "\0").update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, digest, authority.publicKey, Buffer.from(signed.signature, "base64")));
});

test("each of a person's devices registers, and their registrations share no identity hash", () => {
  const phone = envelope("alice", commitment("alice-phone"));
  const state = { root: empty.root, leaves: [phone.data.commitment], members: [phone.data.identity_hash] };
  const tablet = envelope("alice", commitment("alice-tablet"));
  const release = build(state, [tablet]);
  assert.deepEqual(release.commitments, [tablet.data.commitment]);
  assert.notEqual(tablet.data.identity_hash, phone.data.identity_hash);
  const both = build(empty, [envelope("dan", commitment("d")), envelope("dan", commitment("d2"))]);
  assert.equal(new Set(both.members).size, 2);
});

test("the gate refuses what the chain would", () => {
  const a = envelope("alice", commitment("a"));
  const state = { root: empty.root, leaves: [a.data.commitment], members: [a.data.identity_hash] };
  rejects(() => build(state, [envelope("carol", a.data.commitment)]), "duplicate_commitment");
  rejects(() => build(empty, [envelope("erin", "ff".repeat(32))]), "invalid_commitment");
  // An enrollment signed for another commitment's scope.
  rejects(() => build(empty, [envelope("ivy", commitment("i"), { signedFor: commitment("i-other") })]), "invalid_enrollment_signature");
  const forged = envelope("frank", commitment("f"));
  forged.data.commitment = commitment("f-other");
  rejects(() => build(empty, [forged]), "invalid_device_signature");
  const unenrolled = envelope("gina", commitment("g"));
  unenrolled.data.identity_hash = "1".repeat(64);
  rejects(() => build(empty, [unenrolled]), "invalid_enrollment_signature");
  const stale = envelope("hal", commitment("h"));
  stale.data.beacon_block_height = 2;
  rejects(() => build(empty, [stale]), "invalid_or_expired_beacon");
  const replace = envelope("bob", commitment("b"));
  replace.op = "replace";
  rejects(() => build(empty, [replace]), "invalid_envelope");
});

test("a person suspends only their own registrations, chosen or all but one", () => {
  const who = (name) => (c) => crypto.createHash("sha256").update(`id:${name}\n${scope(c)}`).digest("hex");
  const [laptop, phone, tablet, bobs] = ["laptop", "phone", "tablet", "bob"].map(commitment);
  const snapshot = { root: "f".repeat(64), leaves: [laptop, phone, tablet, bobs],
    members: [who("alice")(laptop), who("alice")(phone), who("alice")(tablet), who("bob")(bobs)].sort() };

  // All but this device (a theft): Bob's registration is never touched.
  const s = M.buildMembershipSuspension({ snapshot, memberOf: who("alice"), pick: (c) => c !== laptop });
  assert.equal(s.contract, M.SUSPEND_CONTRACT);
  assert.equal(s.expected_root, snapshot.root);
  assert.deepEqual(s.commitments, [phone, tablet].sort());
  assert.equal(s.reason, "owner");
  assert.equal(s.members, undefined, "a suspension names no registration's identity hash");
  assert.throws(() => M.buildMembershipSuspension({ snapshot, memberOf: who("alice"), pick: () => true, reason: "bored" }), /Unknown suspension reason/);

  // Bob's commitment, asked for by Alice, isn't hers: nothing to suspend.
  assert.throws(() => M.buildMembershipSuspension({ snapshot, memberOf: who("alice"), pick: (c) => c === bobs }), /Nothing to suspend/);

  // Signed as the chain checks it: sha256(contract \0 data).
  const signed = M.signMembershipSuspension(s, authority.privateKey);
  assert.equal(signed.type, 17);
  const message = crypto.createHash("sha256").update(M.SUSPEND_CONTRACT + "\0").update(JSON.stringify(signed.data)).digest();
  assert.ok(crypto.verify(null, message, authority.publicKey, Buffer.from(signed.signature, "base64")));
});

test("suspended devices stay registered and come back only through a reinstatement", () => {
  const who = (name) => (c) => crypto.createHash("sha256").update(`id:${name}\n${scope(c)}`).digest("hex");
  const [laptop, phone, bobs] = ["laptop", "phone", "bob"].map(commitment);
  // The ledger after Alice's phone tripped: the tree shows the suspended leaf.
  const snapshot = { root: "e".repeat(64), leaves: [laptop, M.SUSPENDED_LEAF, bobs], suspended: [phone],
    members: [who("alice")(laptop), who("alice")(phone), who("bob")(bobs)].sort() };

  // Already suspended: a second suspension of it is nothing.
  assert.throws(() => M.buildMembershipSuspension({ snapshot, memberOf: who("alice"), pick: (c) => c === phone, reason: "tripwire" }), /Nothing to suspend/);

  const s2 = M.buildDeviceSuspension({ snapshot: { ...snapshot, leaves: [laptop, phone, bobs], suspended: [] }, commitment: laptop, reason: "fraud_metric" });
  // Only the person's own suspended devices are reinstated.
  assert.throws(() => M.buildMembershipReinstatement({ snapshot, memberOf: who("bob"), pick: () => true }), /Nothing to reinstate/);
  assert.throws(() => M.buildMembershipReinstatement({ snapshot, memberOf: who("alice"), pick: (c) => c === laptop }), /Nothing to reinstate/);
  const r = M.buildMembershipReinstatement({ snapshot, memberOf: who("alice"), pick: () => true });
  assert.deepEqual(r, { contract: M.REINSTATE_CONTRACT, expected_root: snapshot.root, commitments: [phone] });
  assert.deepEqual(Object.keys(r), [...Object.keys(r)].sort(), "sorted keys: a re-encoding app sends the signed bytes");
  assert.deepEqual(Object.keys(s2), [...Object.keys(s2)].sort());

  // The gate's half; the RA co-signs the same message, as the chain checks.
  const signed = M.signMembershipReinstatement(r, authority.privateKey);
  const message = crypto.createHash("sha256").update(M.REINSTATE_CONTRACT + "\0").update(JSON.stringify(r)).digest();
  assert.deepEqual(M.reinstatementMessage(JSON.stringify(r)), message);
  assert.ok(crypto.verify(null, message, authority.publicKey, Buffer.from(signed.signature, "base64")));
});
