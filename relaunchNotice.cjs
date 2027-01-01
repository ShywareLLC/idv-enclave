"use strict";
// A chain relaunch is announced, never silent (core cmd/tsa-witness relaunch.go):
// the chain operator signs a notice naming the old chain's final witnessed head
// and its successor, and the witness follows the new chain only on it. On
// Thumbprint's chain the operator key is this enclave's poll key, so the notice
// is signed here (POST /sign-relaunch), as every other operator act is.
const crypto = require("node:crypto");

const RELAUNCH_CONTRACT = "shyware-chain-relaunch-v1";
const CHAIN_ID = /^[a-z0-9]{6,32}$/;
const HASH = /^[0-9A-Fa-f]{64}$/;

// sha256(contract \0 old \0 height \0 block hash \0 app hash \0 new \0 issued_at); hashes upper-case hex.
function relaunchMessage(n) {
  return crypto.createHash("sha256").update([RELAUNCH_CONTRACT, n.old_chain_id, String(n.final_height),
    String(n.final_block_hash).toUpperCase(), String(n.final_app_hash).toUpperCase(), n.new_chain_id, String(n.issued_at_unix)].join("\0")).digest();
}

// The notice for body {old_chain_id, final_height, final_block_hash, final_app_hash, new_chain_id},
// signed now with privateKey (hex signature, as the witness reads it); null when malformed.
function signRelaunchNotice(body, privateKey, now = Date.now()) {
  const b = body || {};
  if (!CHAIN_ID.test(String(b.old_chain_id || "")) || !CHAIN_ID.test(String(b.new_chain_id || "")) || b.old_chain_id === b.new_chain_id
    || !Number.isSafeInteger(b.final_height) || b.final_height <= 0 || !HASH.test(String(b.final_block_hash || "")) || !HASH.test(String(b.final_app_hash || ""))) return null;
  const n = { contract: RELAUNCH_CONTRACT, old_chain_id: b.old_chain_id, final_height: b.final_height,
    final_block_hash: b.final_block_hash.toUpperCase(), final_app_hash: b.final_app_hash.toUpperCase(), new_chain_id: b.new_chain_id,
    issued_at_unix: Math.floor(now / 1000) };
  return { ...n, sig: crypto.sign(null, relaunchMessage(n), privateKey).toString("hex") };
}

module.exports = { RELAUNCH_CONTRACT, relaunchMessage, signRelaunchNotice };
