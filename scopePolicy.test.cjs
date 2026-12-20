"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scopeAllowed } = require("./scopePolicy.cjs");

test("via Didit: Didit tenants get store scopes and the recovery scope", () => {
  assert.ok(scopeAllowed("didit", "store", "vault-1"));
  assert.ok(scopeAllowed("didit", "recovery", "holder"));
  assert.ok(!scopeAllowed("didit", "recovery", "other"));
  assert.ok(!scopeAllowed("didit", "chat", "x"));
  assert.ok(!scopeAllowed("didit", "voting", "p1"));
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
