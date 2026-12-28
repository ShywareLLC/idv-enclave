"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { pollCreateMessage } = require("./pollCreateMessage.cjs");

const base = { poll_id: "p1", question: "Q?", options: ["a", "b"], voting_method: "plurality", start_time: 10, end_time: 0 };

test("an ordinary poll's message is unchanged", () => {
  assert.equal(pollCreateMessage(base), "p1:Q?:a,b:plurality:10:0");
});

test("display name, sealed and zk say so, in the chain's order", () => {
  assert.equal(pollCreateMessage({ ...base, display_name: "Bill" }), "p1:Bill:Q?:a,b:plurality:10:0");
  assert.equal(pollCreateMessage({ ...base, zk: true }), "p1:Q?:a,b:plurality:10:0:zk");
  assert.equal(pollCreateMessage({ ...base, sealed: true, zk: true }), "p1:Q?:a,b:plurality:10:0:sealed:zk");
  assert.equal(pollCreateMessage({ ...base, zk: "true" }), "p1:Q?:a,b:plurality:10:0", "only a boolean true");
});
