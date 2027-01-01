"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { deviceClearMessage } = require("./deviceClear.cjs");

test("the device clear message matches core's vector", () => {
  const m = deviceClearMessage({ ledger: "community", tenant: "keybox", key_id: "k1", person: "ab".repeat(32), expires_at: 1800000120 });
  assert.equal(m.toString("hex"), "d5c7145abc987bb1b6d0a759fb4d305c58892ab001ed081fd6991b922ccba281");
});
