const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const express = require("express");
const ohttp = require("./ohttp.cjs");

const listen = (handler, host = "127.0.0.1") => new Promise((resolve) => {
  const server = http.createServer(handler).listen(0, host, () => resolve(server));
});

test("the gateway key is derived from the signing key: stable for one key, different for another", async () => {
  const signing = crypto.generateKeyPairSync("ed25519").privateKey;
  const a = await ohttp.deriveGatewayKey(signing), b = await ohttp.deriveGatewayKey(signing);
  const other = await ohttp.deriveGatewayKey(crypto.generateKeyPairSync("ed25519").privateKey);
  assert.equal(a.config.toString("hex"), b.config.toString("hex"));
  assert.notEqual(a.config.toString("hex"), other.config.toString("hex"));
  assert.equal(a.config.length, 41);
  assert.equal(a.config.subarray(0, 3).toString("hex"), "010020");
  assert.equal(a.config.subarray(35).toString("hex"), "000400010001");
});

test("a sealed request is served by the ordinary routes; the edge's word comes only from the outer request", async () => {
  const signing = crypto.generateKeyPairSync("ed25519").privateKey;
  const key = await ohttp.deriveGatewayKey(signing);
  const app = express();
  app.use(express.json());
  app.post("/attest", (req, res) => res.json({got: req.body, ip: req.get("cf-connecting-ip") || null,
    auth: req.get("authorization") || null, sealed: req.get("x-ohttp") || null}));
  const inner = await listen(app);
  ohttp.installOhttpGateway(app, {key, innerPort: inner.address().port, express, log: () => {}});
  const outer = await listen(app);
  const base = `http://127.0.0.1:${outer.address().port}`;
  try {
    const keys = Buffer.from(await (await fetch(`${base}/ohttp-keys`)).arrayBuffer());
    assert.deepEqual(keys, Buffer.concat([Buffer.from([0, 41]), key.config]));

    const send = async (headers, outerHeaders = {}) => {
      const message = ohttp.encodeRequest({method: "POST", authority: "attest.thumbprint.us", path: "/attest",
        headers: [["content-type", "application/json"], ...headers], body: Buffer.from(JSON.stringify({poll_id: "p"}))});
      const client = await ohttp.encapsulate(key.config, message);
      const response = await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req", ...outerHeaders}, body: client.sealed});
      assert.equal(response.status, 200);
      const opened = ohttp.decodeResponse(client.open(Buffer.from(await response.arrayBuffer())));
      return {status: opened.status, body: JSON.parse(opened.body.toString())};
    };
    const plain = await send([["authorization", "Bearer s"], ["cf-connecting-ip", "6.6.6.6"]], {"cf-connecting-ip": "203.0.113.9"});
    assert.deepEqual(plain, {status: 200, body: {got: {poll_id: "p"}, ip: "203.0.113.9", auth: "Bearer s", sealed: "1"}});
    assert.equal((await send([["cf-connecting-ip", "6.6.6.6"]])).body.ip, null);

    const garbage = await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req"}, body: Buffer.alloc(80, 1)});
    assert.equal(garbage.status, 400);
    const otherKey = await ohttp.deriveGatewayKey(crypto.generateKeyPairSync("ed25519").privateKey);
    const wrong = await ohttp.encapsulate(otherKey.config, ohttp.encodeRequest({method: "GET", path: "/health"}));
    assert.equal((await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req"}, body: wrong.sealed})).status, 400);
  } finally { inner.close(); outer.close(); }
});

test("gateway and client round trip, including a response with no header or body sections", async () => {
  const key = await ohttp.deriveGatewayKey(crypto.generateKeyPairSync("ed25519").privateKey);
  const gateway = ohttp.createGateway(key);
  const message = ohttp.encodeRequest({method: "GET", authority: "attest.thumbprint.us", path: "/health"});
  const client = await ohttp.encapsulate(key.config, message);
  const opened = await gateway.open(client.sealed);
  assert.deepEqual(ohttp.decodeRequest(opened.request).path, "/health");
  const reply = ohttp.decodeResponse(client.open(opened.seal(ohttp.encodeResponse({status: 204}))));
  assert.equal(reply.status, 204);
});
