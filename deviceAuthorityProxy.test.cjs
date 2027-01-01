"use strict";
const test = require("node:test");
const assert = require("node:assert");
const http = require("http");
const express = require("express");
const { deviceAuthorityProxy } = require("./deviceAuthorityProxy.cjs");

const listen = (h) => new Promise((ok) => { const s = http.createServer(h).listen(0, "127.0.0.1", () => ok(s)); });

test("the device authority is reached byte for byte under its prefix, nothing else is", async () => {
  const seen = [];
  const authority = await listen((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      seen.push([req.method, req.url, req.headers["x-attest-token"], req.headers.authorization, b]);
      res.writeHead(201, { "content-type": "application/json", "x-from": "authority" }); res.end('{"ok":true}');
    });
  });
  const app = express();
  app.use(deviceAuthorityProxy(`http://127.0.0.1:${authority.address().port}`));
  app.use(express.json());
  app.post("/attest", (req, res) => res.json({ enclave: true }));
  const front = await listen(app);
  const url = (p) => `http://127.0.0.1:${front.address().port}${p}`;
  const raw = '{ "spaced":  "exact" }';
  const r = await fetch(url("/device-authority/v1/keybox/attest/register"), { method: "POST", body: raw,
    headers: { "content-type": "application/json", "x-attest-token": "tok", authorization: "Bearer b" } });
  assert.equal(r.status, 201);
  assert.equal(r.headers.get("x-from"), "authority");
  assert.deepEqual(seen[0], ["POST", "/v1/keybox/attest/register", "tok", "Bearer b", raw]);
  const e = await fetch(url("/attest"), { method: "POST", body: "{}", headers: { "content-type": "application/json" } });
  assert.deepEqual(await e.json(), { enclave: true });
  assert.equal(seen.length, 1);
  assert.throws(() => deviceAuthorityProxy("http://10.0.0.5:8096"), /loopback/);
  assert.equal(deviceAuthorityProxy(""), null);
  front.close(); authority.close();
});
