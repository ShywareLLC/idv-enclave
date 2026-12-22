const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const express = require("express");
const ohttp = require("./ohttp.cjs");

const listen = (handler, host = "127.0.0.1") => new Promise((resolve) => {
  const server = http.createServer(handler).listen(0, host, () => resolve(server));
});

// The pre-X-Wing derivation, kept here to prove the X25519 pin did not move.
async function legacyX25519Config(signing) {
  const {DhkemX25519HkdfSha256} = require("@hpke/core");
  const kem = new DhkemX25519HkdfSha256();
  const seed = signing.export({type: "pkcs8", format: "der"}).subarray(-32);
  const pair = await kem.deriveKeyPair(crypto.hkdfSync("sha256", seed, "populist-idv-ohttp", "v1", 32));
  return ohttp.keyConfig(1, Buffer.from(await kem.serializePublicKey(pair.publicKey)));
}

test("the gateway keys are derived from the signing key: X-Wing first, X25519 unchanged", async () => {
  const signing = crypto.generateKeyPairSync("ed25519").privateKey;
  const [a, b, other] = await Promise.all([signing, signing, crypto.generateKeyPairSync("ed25519").privateKey].map(ohttp.deriveGatewayKeys));
  assert.deepEqual(a.map((k) => k.config.toString("hex")), b.map((k) => k.config.toString("hex")));
  assert.notEqual(a[0].config.toString("hex"), other[0].config.toString("hex"));
  const [xwing, x25519] = a;
  assert.equal(xwing.config.length, 3 + 1216 + 6);
  assert.equal(xwing.config.subarray(0, 3).toString("hex"), "02647a");
  assert.equal(xwing.config.subarray(-6).toString("hex"), "000400010002");
  assert.equal(x25519.config.length, 41);
  assert.equal(x25519.config.subarray(0, 3).toString("hex"), "010020");
  assert.equal(x25519.config.subarray(35).toString("hex"), "000400010001");
  assert.equal(x25519.config.toString("hex"), (await legacyX25519Config(signing)).toString("hex"));
  assert.equal(ohttp.parseKeyConfig(xwing.config).suite.name, "xwing");
  assert.throws(() => ohttp.parseKeyConfig(Buffer.concat([xwing.config.subarray(0, -2), Buffer.from([0, 1])])), /unsupported/);
});

test("a sealed request is served by the ordinary routes; the edge's word comes only from the outer request", async () => {
  const signing = crypto.generateKeyPairSync("ed25519").privateKey;
  const keys = await ohttp.deriveGatewayKeys(signing);
  const app = express();
  app.use(express.json());
  app.post("/attest", (req, res) => res.json({got: req.body, ip: req.get("cf-connecting-ip") || null,
    auth: req.get("authorization") || null, sealed: req.get("x-ohttp") || null}));
  const inner = await listen(app);
  ohttp.installOhttpGateway(app, {keys, innerPort: inner.address().port, express, log: () => {}});
  const outer = await listen(app);
  const base = `http://127.0.0.1:${outer.address().port}`;
  try {
    const document = Buffer.from(await (await fetch(`${base}/ohttp-keys`)).arrayBuffer());
    assert.deepEqual(document, Buffer.concat([Buffer.from([0x04, 0xc9]), keys[0].config, Buffer.from([0, 41]), keys[1].config]));

    const send = async (headers, outerHeaders = {}, config = keys[0].config) => {
      const message = ohttp.encodeRequest({method: "POST", authority: "attest.thumbprint.us", path: "/attest",
        headers: [["content-type", "application/json"], ...headers], body: Buffer.from(JSON.stringify({poll_id: "p"}))});
      const client = await ohttp.encapsulate(config, message);
      const response = await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req", ...outerHeaders}, body: client.sealed});
      assert.equal(response.status, 200);
      const opened = ohttp.decodeResponse(client.open(Buffer.from(await response.arrayBuffer())));
      return {status: opened.status, body: JSON.parse(opened.body.toString())};
    };
    const plain = await send([["authorization", "Bearer s"], ["cf-connecting-ip", "6.6.6.6"]], {"cf-connecting-ip": "203.0.113.9"});
    assert.deepEqual(plain, {status: 200, body: {got: {poll_id: "p"}, ip: "203.0.113.9", auth: "Bearer s", sealed: "1"}});
    assert.equal((await send([["cf-connecting-ip", "6.6.6.6"]])).body.ip, null);
    // The classical configuration still serves clients that pinned it.
    assert.deepEqual(await send([], {}, keys[1].config), {status: 200, body: {got: {poll_id: "p"}, ip: null, auth: null, sealed: "1"}});
    // A request naming key 1 with X-Wing's suite is refused, not misread.
    const swapped = await ohttp.encapsulate(keys[0].config, ohttp.encodeRequest({method: "GET", path: "/health"}));
    swapped.sealed[0] = 1;
    assert.equal((await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req"}, body: swapped.sealed})).status, 400);

    const garbage = await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req"}, body: Buffer.alloc(80, 1)});
    assert.equal(garbage.status, 400);
    const [otherKey] = await ohttp.deriveGatewayKeys(crypto.generateKeyPairSync("ed25519").privateKey);
    const wrong = await ohttp.encapsulate(otherKey.config, ohttp.encodeRequest({method: "GET", path: "/health"}));
    assert.equal((await fetch(`${base}/ohttp`, {method: "POST", headers: {"content-type": "message/ohttp-req"}, body: wrong.sealed})).status, 400);
  } finally { inner.close(); outer.close(); }
});

test("gateway and client round trip on both suites, including a response with no header or body sections", async () => {
  const keys = await ohttp.deriveGatewayKeys(crypto.generateKeyPairSync("ed25519").privateKey);
  const gateway = ohttp.createGateway(keys);
  for (const key of keys) {
    const message = ohttp.encodeRequest({method: "GET", authority: "attest.thumbprint.us", path: "/health"});
    const client = await ohttp.encapsulate(key.config, message);
    assert.equal(client.sealed.length, 7 + key.suite.encSize + message.length + 16);
    const opened = await gateway.open(client.sealed);
    assert.equal(opened.suite, key.suite.name);
    assert.deepEqual(ohttp.decodeRequest(opened.request).path, "/health");
    const reply = ohttp.encodeResponse({status: 204});
    const sealedReply = opened.seal(reply);
    assert.equal(sealedReply.length, Math.max(12, key.suite.nk) + reply.length + 16);
    assert.equal(ohttp.decodeResponse(client.open(sealedReply)).status, 204);
  }
});
