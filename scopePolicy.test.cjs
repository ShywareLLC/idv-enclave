"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scopeAllowed } = require("./scopePolicy.cjs");

test("Didit tenants get store scopes and the recovery scope", () => {
  assert.ok(scopeAllowed("didit", "store", "vault-1"));
  assert.ok(scopeAllowed("didit", "recovery", "holder"));
  assert.ok(!scopeAllowed("didit", "recovery", "other"));
  assert.ok(!scopeAllowed("didit", "chat", "x"));
});

test("Identus tenants get only the recovery scope; wallet and unknown tenants get none", () => {
  assert.ok(scopeAllowed("identus", "recovery", "holder"));
  assert.ok(!scopeAllowed("identus", "store", "vault-1"));
  assert.ok(!scopeAllowed("wallet", "recovery", "holder"));
  assert.ok(!scopeAllowed(null, "store", "vault-1"));
  assert.ok(!scopeAllowed("constructor", "store", "x"));
});
