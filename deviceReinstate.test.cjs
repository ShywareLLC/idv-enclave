"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { deviceReinstateMessage } = require("./deviceReinstate.cjs");

test("the device reinstatement message matches core's vector", () => {
  const m = deviceReinstateMessage({ ledger: "community", tenant: "keybox", key_id: "k1", person: "ab".repeat(32), expires_at: 1800000120 });
  assert.equal(m.toString("hex"), "4fbaf775dfad0d6c0ec029d2d13c04eb6898156c3fa084380d1595adffc2b350");
});
