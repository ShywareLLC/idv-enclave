"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { browserCors } = require("./browserCors.cjs");

function run(method, path) {
  const res = { headers: {}, status: null, set(h) { Object.assign(this.headers, h); return this; }, sendStatus(s) { this.status = s; return this; } };
  let nexted = false;
  browserCors({ method, path }, res, () => { nexted = true; });
  return { res, nexted };
}

test("browser routes get CORS; preflight ends with 204", () => {
  for (const p of ["/attest", "/device-secret/enroll", "/enroll/wallet", "/enroll/firebase", "/identus/presentation-request", "/identus/attest"]) {
    const pre = run("OPTIONS", p);
    assert.equal(pre.res.status, 204); assert.equal(pre.nexted, false);
    assert.equal(pre.res.headers["Access-Control-Allow-Origin"], "*");
    const post = run("POST", p);
    assert.equal(post.nexted, true); assert.equal(post.res.headers["Access-Control-Allow-Methods"], "POST");
    assert.equal(post.res.headers["Access-Control-Allow-Credentials"], undefined);
  }
});

test("other routes get no CORS", () => {
  for (const p of ["/audit-log", "/didit-webhook", "/attest/extra"]) {
    const r = run("OPTIONS", p);
    assert.equal(r.nexted, true); assert.deepEqual(r.res.headers, {});
  }
});
