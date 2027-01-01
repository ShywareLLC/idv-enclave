"use strict";
// Device memory meets the member registry (one suspension, two triggers).
//
// A relay remembers App Attest keys (core services/attest): counter, accounts
// per key, build hashes, DeviceCheck bits. It can't suspend a device on chain
// itself: only this enclave can tell which registry leaf a key belongs to, and
// it learns that here, at the person's own request, never from the relay:
//
//   1. the relay signs a key token for an attested key it already knows
//      {contract, op: "key", ledger, tenant, key_id, expires_at};
//   2. the device sends the token, its leaf's commitment and its identity
//      proof here over OHTTP (POST /membership/bind) as part of registering,
//      before the registration is published; the relay never sees the
//      commitment next to the key. The binding counts once the registration
//      is published with the binder's own identity hash for that leaf, and
//      until then the relay refuses the key (it is admitted only once it can
//      be suspended on chain);
//   3. when the key trips, the relay asks POST /membership/device-suspend
//      {op: "suspend", key_id, reason} and broadcasts the gate-signed tx 17
//      it gets back; POST /membership/key-status {op: "status", key_id} says
//      whether the key is bound and its leaf suspended.
//
// Relay statements are JSON strings signed with the relay's device-memory
// ML-DSA-65 key (DEVICE_MEMORY_KEYS="<ledger>=<public key hex>,...") over
// sha256 of their exact bytes: requests {statement, sig} (base64), issued
// within 120 s; key tokens valid at most 10 minutes.
//
// Roles (core embodiments/shyware/api role.go): the device authority, on this
// VM, holds the DEVICE_MEMORY_KEYS key (key tokens, suspensions, status); the
// ingress relay only asks a key's status, with its own key listed in
// DEVICE_STATUS_KEYS ("<ledger>=<public key hex>,..."), which signs nothing else.
const crypto = require("node:crypto");
const pq = require("./pqKey.cjs");

const CONTRACT = "shyware-device-memory-v1";
const SKEW_S = 120;
const KEY_TOKEN_TTL_S = 600;
const DEVICE_REASONS = new Set(["tripwire", "fraud_metric", "devicecheck"]);
const KEY_ID = /^[A-Za-z0-9+/=_-]{16,128}$/;

// {ledger: [{key, ops}]}: full keys (every op) and status-only keys.
function relayKeys(env, statusEnv) {
  const out = {};
  const add = (list, ops) => String(list || "").split(",").map((e) => e.trim()).filter(Boolean).forEach((e) => {
    const i = e.indexOf("=");
    (out[e.slice(0, i)] ||= []).push({ key: pq.publicKeyFromHex(e.slice(i + 1).toLowerCase()), ops });
  });
  add(env, null);
  add(statusEnv, new Set(["status"]));
  return out;
}

// A relay's signed statement, checked: the ledger's key signed these exact
// bytes, for this op, in time. Returns the statement or throws.
function relayStatement(keys, raw, sigB64, op, now = Date.now()) {
  let s;
  try { s = JSON.parse(String(raw)); } catch { throw Object.assign(new Error("Invalid statement"), { status: 400 }); }
  const entries = keys[s?.ledger];
  if (!entries) throw Object.assign(new Error("No device memory key for this ledger"), { status: 403 });
  const allowed = (Array.isArray(entries) ? entries : [{ key: entries, ops: null }]).filter((e) => !e.ops || e.ops.has(op));
  if (s.contract !== CONTRACT || s.op !== op || typeof s.tenant !== "string" || !KEY_ID.test(String(s.key_id || ""))) {
    throw Object.assign(new Error("Invalid statement"), { status: 400 });
  }
  const digest = crypto.createHash("sha256").update(Buffer.from(String(raw))).digest();
  const sig = Buffer.from(String(sigB64 || ""), "base64");
  if (!allowed.some((e) => pq.verify(e.key, digest, sig))) {
    throw Object.assign(new Error("Not the relay's statement"), { status: 403 });
  }
  const t = Math.floor(now / 1000);
  if (op === "key" ? !(Number.isInteger(s.expires_at) && s.expires_at > t && s.expires_at - t <= KEY_TOKEN_TTL_S)
    : !(Number.isInteger(s.issued_at) && Math.abs(t - s.issued_at) <= SKEW_S)) {
    throw Object.assign(new Error("Stale statement"), { status: 403 });
  }
  if (op === "suspend" && !DEVICE_REASONS.has(s.reason)) throw Object.assign(new Error("Unknown suspension reason"), { status: 400 });
  return s;
}

function install(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS device_bindings (
    ledger TEXT NOT NULL, tenant TEXT NOT NULL, key_id TEXT NOT NULL, commitment TEXT NOT NULL,
    created_at TEXT NOT NULL, reinstated_at TEXT, PRIMARY KEY (ledger, tenant, key_id))`);
  // member: memberOf(commitment) for the person who bound it, the identity hash
  // their registration of that leaf carries.
  if (!db.prepare("PRAGMA table_info(device_bindings)").all().some((c) => c.name === "member")) {
    db.exec("ALTER TABLE device_bindings ADD COLUMN member TEXT");
  }
  const get = db.prepare("SELECT commitment, member, reinstated_at FROM device_bindings WHERE ledger = ? AND tenant = ? AND key_id = ?");
  const put = db.prepare("INSERT OR IGNORE INTO device_bindings (ledger, tenant, key_id, commitment, member, created_at) VALUES (?, ?, ?, ?, ?, ?)");
  const replace = db.prepare("UPDATE device_bindings SET commitment = ?, member = ?, created_at = ?, reinstated_at = NULL WHERE ledger = ? AND tenant = ? AND key_id = ?");
  const reinstated = db.prepare("UPDATE device_bindings SET reinstated_at = ? WHERE ledger = ? AND tenant = ? AND commitment = ?");
  return {
    get: (ledger, tenant, keyId) => get.get(ledger, tenant, keyId) || null,
    // One binding per key; a device's leaf may carry several keys (a reinstall).
    // A binding whose registration isn't published yet (published === false)
    // may be replaced, so a refused registration never strands the key.
    bind(ledger, tenant, keyId, commitment, member, { published = true } = {}, now = new Date()) {
      put.run(ledger, tenant, keyId, commitment, member, now.toISOString());
      const row = get.get(ledger, tenant, keyId);
      if (row.commitment === commitment && (row.member || member) === member) return true;
      if (published) return false;
      replace.run(commitment, member, now.toISOString(), ledger, tenant, keyId);
      return true;
    },
    markReinstated(ledger, tenant, commitments, now = new Date()) {
      for (const c of commitments) reinstated.run(now.toISOString(), ledger, tenant, c);
    },
  };
}

// Whether a binding's registration is published: its leaf is registered and
// the registry lists the binder's identity hash for it (a binding made for
// someone else's leaf never counts).
function published(binding, snapshot) {
  if (!binding) return false;
  const registered = (snapshot?.leaves || []).includes(binding.commitment) || (snapshot?.suspended || []).includes(binding.commitment);
  return registered && (!binding.member || (snapshot?.members || []).includes(binding.member));
}

// The key's state as the relay needs it: bound to its published leaf, that
// leaf suspended, and reinstated since its binding (the tripwire then leaves a
// false positive alone). A binding whose registration isn't published yet is
// not bound: the relay refuses the key until it is, except for the one write
// that publishes it (pending: a binding is recorded, naming no leaf here).
function keyStatus(binding, snapshot) {
  if (!published(binding, snapshot)) {
    const listed = binding && ((snapshot?.leaves || []).includes(binding.commitment) || (snapshot?.suspended || []).includes(binding.commitment));
    return { bound: false, ...(binding && !listed ? { pending: true } : {}), suspended: false, reinstated: false };
  }
  const suspended = (snapshot?.suspended || []).includes(binding.commitment);
  return { bound: true, suspended, reinstated: !suspended && Boolean(binding.reinstated_at) };
}

module.exports = { CONTRACT, DEVICE_REASONS, KEY_TOKEN_TTL_S, relayKeys, relayStatement, install, published, keyStatus };
