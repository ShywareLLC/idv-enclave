"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scopeAllowed } = require("./scopePolicy.cjs");

test("via Didit: Didit tenants get voting polls, store and chat scopes and the recovery scope", () => {
  assert.ok(scopeAllowed("didit", "voting", "p1"));
  assert.ok(scopeAllowed("didit", "store", "vault-1"));
  assert.ok(scopeAllowed("didit", "recovery", "holder"));
  assert.ok(!scopeAllowed("didit", "recovery", "other"));
  assert.ok(scopeAllowed("didit", "chat", "inbox-1"));
  assert.ok(!scopeAllowed("didit", "wire", "x"));
});

test("via Didit: Identus tenants get only the recovery scope; wallet and unknown tenants get none", () => {
  assert.ok(scopeAllowed("identus", "recovery", "holder"));
  assert.ok(!scopeAllowed("identus", "store", "vault-1"));
  assert.ok(!scopeAllowed("identus", "voting", "p1"));
  assert.ok(!scopeAllowed("wallet", "recovery", "holder"));
  assert.ok(!scopeAllowed(null, "store", "vault-1"));
  assert.ok(!scopeAllowed("constructor", "store", "x"));
});

test("via Identus: only Identus tenants, for voting and store, never recovery", () => {
  assert.ok(scopeAllowed("identus", "voting", "p1", "identus"));
  assert.ok(scopeAllowed("identus", "store", "b1", "identus"));
  assert.ok(!scopeAllowed("identus", "recovery", "holder", "identus"));
  assert.ok(!scopeAllowed("didit", "store", "vault-1", "identus"), "a credential never attests a Didit tenant's scope");
  assert.ok(!scopeAllowed("identus", "voting", "p1", "wallet"));
  assert.ok(!scopeAllowed("identus", "voting", "p1", "constructor"));
});

test("via wallet: only wallet tenants, for their working scopes and the holder scope", () => {
  for (const [core, id] of [["voting", "p1"], ["store", "b1"], ["chat", "c1"], ["wire", "w1"], ["recovery", "holder"]]) assert.ok(scopeAllowed("wallet", core, id, "wallet"), core);
  assert.ok(!scopeAllowed("wallet", "recovery", "other", "wallet"));
  assert.ok(!scopeAllowed("didit", "voting", "p1", "wallet"), "a wallet never attests a Didit tenant's scope");
  assert.ok(!scopeAllowed("identus", "voting", "p1", "wallet"));
  assert.ok(!scopeAllowed("wallet", "voting", "p1", "didit"));
  assert.ok(!scopeAllowed("wallet", "voting", "p1", "identus"));
});

test("wire notes: the receive-address scope on every path, and no other notes scope", () => {
  assert.ok(scopeAllowed("didit", "notes", "receive"));
  assert.ok(scopeAllowed("identus", "notes", "receive", "identus"));
  assert.ok(scopeAllowed("wallet", "notes", "receive", "wallet"));
  assert.ok(!scopeAllowed("didit", "notes", "usd"));
  assert.ok(!scopeAllowed("identus", "notes", "receive"), "Didit never attests an Identus tenant's working scope");
  assert.ok(!scopeAllowed("wallet", "notes", "usd", "wallet"));
});
