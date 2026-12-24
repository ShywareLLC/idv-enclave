'use strict';

// Oblivious HTTP (RFC 9458) gateway with Binary HTTP (RFC 9292) messages.
//
// Cloudflare fronts this service (attest.thumbprint.us) and terminates TLS,
// so without this it can read every request: Didit session ids, enrolled
// device proofs, recovery keys on their way back, the operator's shared
// secrets. Clients therefore seal each request (method, path, headers, body)
// to this service's HPKE key, which they pin, and post the sealed bytes to
// /ohttp; Cloudflare relays ciphertext. The gateway opens the request,
// serves it through the ordinary routes on a loopback-only listener, and
// seals the response with a key only that request's sender can derive.
//
// The HPKE keys are derived from the service's 32-byte root seed (RFC 9180
// DeriveKeyPair over an HKDF of it; pqKey.cjs rootSeed, formerly the seed of
// its Ed25519 signing key), so they need no second secret and the key
// configuration clients pin is unchanged.
//
// Two key configurations, served in preference order (RFC 9540):
//   key 2: X-Wing (MLKEM768-X25519, KEM 0x647a), HKDF-SHA256, AES-256-GCM.
//          Post-quantum: a recording of today's traffic stays sealed even
//          against a future quantum computer, as long as either ML-KEM-768 or
//          X25519 holds.
//   key 1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, for clients
//          without X-Wing (iOS before 26). Classical only.
// Clients use the first configuration whose KEM they support.

const crypto = require("node:crypto");
const http = require("node:http");
const {CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes128Gcm, Aes256Gcm} = require("@hpke/core");
const {XWing} = require("@hpke/hybridkem-x-wing");

const KDF_HKDF_SHA256 = 0x0001;
const NN = 12, TAG = 16;
const REQUEST_LABEL = "message/bhttp request";
const RESPONSE_LABEL = "message/bhttp response";

/** The suites this gateway speaks, by KEM ID. */
const SUITES = {
  xwing: {name: "xwing", kem: 0x647a, kdf: KDF_HKDF_SHA256, aead: 0x0002, nk: 32, cipher: "aes-256-gcm",
    encSize: 1120, publicKeySize: 1216, keyId: 2, deriveInfo: "xwing-v1",
    hpke: new CipherSuite({kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm()})},
  x25519: {name: "x25519", kem: 0x0020, kdf: KDF_HKDF_SHA256, aead: 0x0001, nk: 16, cipher: "aes-128-gcm",
    encSize: 32, publicKeySize: 32, keyId: 1, deriveInfo: "v1",
    hpke: new CipherSuite({kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm()})},
};
const suiteForKem = (kem) => Object.values(SUITES).find((suite) => suite.kem === kem);

// ── QUIC variable-length integers (RFC 9000 §16) ───────────────────────────

function writeVarint(value) {
  if (value < 0x40) return Buffer.from([value]);
  if (value < 0x4000) return Buffer.from([0x40 | (value >> 8), value & 0xff]);
  if (value < 0x40000000) { const b = Buffer.alloc(4); b.writeUInt32BE(value + 0x80000000); return b; }
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(value) | 0xc000000000000000n); return b;
}

function reader(buf) {
  let at = 0;
  const need = (n) => { if (at + n > buf.length) throw new Error("truncated message"); };
  const varint = () => {
    need(1);
    const length = 1 << (buf[at] >> 6);
    need(length);
    let value = BigInt(buf[at] & 0x3f);
    for (let i = 1; i < length; i++) value = (value << 8n) | BigInt(buf[at + i]);
    at += length;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("integer too large");
    return Number(value);
  };
  const bytes = () => { const n = varint(); need(n); const out = buf.subarray(at, at + n); at += n; return out; };
  return {varint, bytes, get done() { return at >= buf.length; }};
}

const withLength = (data) => Buffer.concat([writeVarint(data.length), data]);

// ── Binary HTTP, known-length form (RFC 9292) ──────────────────────────────

function encodeFields(fields) {
  return withLength(Buffer.concat(fields.flatMap(([name, value]) =>
    [withLength(Buffer.from(String(name).toLowerCase())), withLength(Buffer.from(String(value)))])));
}

function decodeFields(section) {
  const r = reader(section), fields = [];
  while (!r.done) fields.push([r.bytes().toString(), r.bytes().toString()]);
  return fields;
}

function decodeRequest(buf) {
  const r = reader(buf);
  if (r.varint() !== 0) throw new Error("not a known-length request");
  const method = r.bytes().toString(), scheme = r.bytes().toString(), authority = r.bytes().toString(), path = r.bytes().toString();
  // RFC 9292 §3.8: a message may end early; missing sections are empty.
  const headers = r.done ? [] : decodeFields(r.bytes());
  const body = r.done ? Buffer.alloc(0) : Buffer.from(r.bytes());
  return {method, scheme, authority, path, headers, body};
}

function encodeRequest({method, scheme = "https", authority = "", path, headers = [], body = Buffer.alloc(0)}) {
  return Buffer.concat([writeVarint(0), withLength(Buffer.from(method)), withLength(Buffer.from(scheme)),
    withLength(Buffer.from(authority)), withLength(Buffer.from(path)), encodeFields(headers), withLength(Buffer.from(body)), writeVarint(0)]);
}

function encodeResponse({status, headers = [], body = Buffer.alloc(0)}) {
  return Buffer.concat([writeVarint(1), writeVarint(status), encodeFields(headers), withLength(Buffer.from(body)), writeVarint(0)]);
}

function decodeResponse(buf) {
  const r = reader(buf);
  if (r.varint() !== 1) throw new Error("not a known-length response");
  let status = r.varint();
  while (status >= 100 && status < 200) { r.bytes(); status = r.varint(); }
  const headers = r.done ? [] : decodeFields(r.bytes());
  const body = r.done ? Buffer.alloc(0) : Buffer.from(r.bytes());
  return {status, headers, body};
}

// ── Oblivious HTTP ─────────────────────────────────────────────────────────

const header = (keyId, suite) => {
  const h = Buffer.alloc(7); h[0] = keyId; h.writeUInt16BE(suite.kem, 1); h.writeUInt16BE(suite.kdf, 3); h.writeUInt16BE(suite.aead, 5); return h;
};
const infoFor = (keyId, suite) => Buffer.concat([Buffer.from(REQUEST_LABEL), Buffer.from([0]), header(keyId, suite)]);
const hkdfExtract = (salt, ikm) => crypto.createHmac("sha256", salt).update(ikm).digest();
const expand = (prk, info, length) =>
  crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest().subarray(0, length);

/** RFC 9458 §4.4: the response key and nonce, from the exported secret, enc and the response nonce. */
function responseKeys(suite, secret, enc, responseNonce) {
  const prk = hkdfExtract(Buffer.concat([enc, responseNonce]), secret);
  return {key: expand(prk, "key", suite.nk), iv: expand(prk, "nonce", NN)};
}

/** The key configuration clients pin: key ID, KEM, public key, then the one KDF/AEAD pair. */
function keyConfig(keyId, publicKey, suite = SUITES.x25519) {
  const pk = Buffer.from(publicKey);
  if (pk.length !== suite.publicKeySize) throw new Error("public key does not fit the suite");
  const c = Buffer.alloc(3 + pk.length + 6);
  c[0] = keyId; c.writeUInt16BE(suite.kem, 1); pk.copy(c, 3);
  c.writeUInt16BE(4, 3 + pk.length); c.writeUInt16BE(suite.kdf, 5 + pk.length); c.writeUInt16BE(suite.aead, 7 + pk.length);
  return c;
}

/** Reads a key configuration this code speaks: its key ID, suite and public key. */
function parseKeyConfig(config) {
  const c = Buffer.from(config);
  if (c.length < 3) throw new Error("bad key configuration");
  const suite = suiteForKem(c.readUInt16BE(1));
  if (!suite || c.length < 3 + suite.publicKeySize + 2) throw new Error("unsupported key configuration");
  const at = 3 + suite.publicKeySize, listLength = c.readUInt16BE(at);
  if (listLength % 4 || c.length !== at + 2 + listLength) throw new Error("bad key configuration");
  let supported = false;
  for (let i = at + 2; i < c.length; i += 4) supported ||= c.readUInt16BE(i) === suite.kdf && c.readUInt16BE(i + 2) === suite.aead;
  if (!supported) throw new Error("unsupported key configuration");
  return {keyId: c[0], suite, publicKey: c.subarray(3, at)};
}

/**
 * The gateway keys, derived from the 32-byte root seed:
 * for each suite, DeriveKeyPair(HKDF-SHA256(seed, salt "populist-idv-ohttp",
 * info "<suite>")). Returned in preference order, X-Wing first.
 */
async function deriveGatewayKeys(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) throw new Error("OHTTP: a 32-byte root seed is required");
  const keys = [];
  for (const suite of [SUITES.xwing, SUITES.x25519]) {
    const ikm = crypto.hkdfSync("sha256", seed, "populist-idv-ohttp", suite.deriveInfo, 32);   // an ArrayBuffer
    const pair = await suite.hpke.kem.deriveKeyPair(ikm);
    const publicKey = Buffer.from(await suite.hpke.kem.serializePublicKey(pair.publicKey));
    keys.push({keyId: suite.keyId, suite, privateKey: pair.privateKey, publicKey, config: keyConfig(suite.keyId, publicKey, suite)});
  }
  return keys;
}

/** RFC 9540 application/ohttp-keys: each configuration with a two-byte length, in preference order. */
const keysDocument = (keys) => Buffer.concat(keys.flatMap(({config}) => {
  const length = Buffer.alloc(2); length.writeUInt16BE(config.length); return [length, config];
}));

function createGateway(keys, {nonce = (length) => crypto.randomBytes(length)} = {}) {
  const byId = new Map((Array.isArray(keys) ? keys : [keys]).map((key) => [key.keyId, {...key, suite: key.suite || SUITES.x25519}]));
  return {
    async open(encapsulated) {
      const buf = Buffer.from(encapsulated);
      if (buf.length < 7) throw new Error("request too short");
      const key = byId.get(buf[0]);
      if (!key) throw new Error("unknown key");
      const {suite} = key;
      if (buf.readUInt16BE(1) !== suite.kem || buf.readUInt16BE(3) !== suite.kdf || buf.readUInt16BE(5) !== suite.aead) throw new Error("unsupported suite");
      if (buf.length < 7 + suite.encSize + TAG) throw new Error("request too short");
      const enc = buf.subarray(7, 7 + suite.encSize), ciphertext = buf.subarray(7 + suite.encSize);
      const context = await suite.hpke.createRecipientContext({recipientKey: key.privateKey, enc, info: infoFor(key.keyId, suite)});
      const request = Buffer.from(await context.open(ciphertext));
      const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), suite.nk));
      return {
        request,
        suite: suite.name,
        seal(response) {
          const responseNonce = nonce(Math.max(NN, suite.nk));
          const {key: aeadKey, iv} = responseKeys(suite, secret, enc, responseNonce);
          const cipher = crypto.createCipheriv(suite.cipher, aeadKey, iv);
          return Buffer.concat([responseNonce, cipher.update(response), cipher.final(), cipher.getAuthTag()]);
        }
      };
    }
  };
}

/** The client's side, for tests and tools: seal a request, open its response. */
async function encapsulate(config, request) {
  const {keyId, suite, publicKey: raw} = parseKeyConfig(config);
  const publicKey = await suite.hpke.kem.deserializePublicKey(raw);
  const context = await suite.hpke.createSenderContext({recipientPublicKey: publicKey, info: infoFor(keyId, suite)});
  const enc = Buffer.from(context.enc);
  const sealed = Buffer.concat([header(keyId, suite), enc, Buffer.from(await context.seal(request))]);
  const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), suite.nk));
  const nonceLength = Math.max(NN, suite.nk);
  return {
    sealed,
    open(response) {
      const responseNonce = response.subarray(0, nonceLength), body = response.subarray(nonceLength);
      const {key, iv} = responseKeys(suite, secret, enc, responseNonce);
      const decipher = crypto.createDecipheriv(suite.cipher, key, iv);
      decipher.setAuthTag(body.subarray(body.length - TAG));
      return Buffer.concat([decipher.update(body.subarray(0, body.length - TAG)), decipher.final()]);
    }
  };
}

// ── The route ──────────────────────────────────────────────────────────────

// Never passed from the sealed request: transport headers, and anything the
// routes would read as the edge's word (cf-connecting-ip is set from the outer
// request, which Cloudflare made).
const DROPPED = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer", "proxy-authorization",
  "proxy-connection", "content-length", "host", "x-forwarded-for", "x-forwarded-proto", "x-ohttp"]);
const fromEdge = (name) => name.startsWith("cf-");

/** Replays an opened request to the loopback listener. */
function replay({port, method, path, headers, body, edgeHeaders}) {
  return new Promise((resolve, reject) => {
    const outgoing = {};
    for (const [name, value] of headers) if (!DROPPED.has(name) && !fromEdge(name)) outgoing[name] = value;
    Object.assign(outgoing, edgeHeaders, {host: "localhost", "x-ohttp": "1"});
    if (body.length) outgoing["content-length"] = String(body.length);
    const request = http.request({host: "127.0.0.1", port, method, path, headers: outgoing}, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({status: response.statusCode,
        headers: Object.entries(response.headers).filter(([name]) => !DROPPED.has(name) && name !== "set-cookie")
          .flatMap(([name, value]) => (Array.isArray(value) ? value : [value]).map((v) => [name, v])),
        body: Buffer.concat(chunks)}));
      response.on("error", reject);
    });
    request.setTimeout(60000, () => request.destroy(new Error("inner request timed out")));
    request.on("error", reject);
    request.end(body);
  });
}

/**
 * GET /ohttp-keys (RFC 9540 application/ohttp-keys) and POST /ohttp.
 * keys: deriveGatewayKeys' result, in preference order.
 * innerPort: the loopback-only listener that serves the same app.
 */
function installOhttpGateway(app, {keys, innerPort, express, log = (m) => console.warn(m)}) {
  const gateway = createGateway(keys);
  const keysBody = keysDocument(Array.isArray(keys) ? keys : [keys]);
  app.get("/ohttp-keys", (_req, res) => res.type("application/ohttp-keys").send(keysBody));
  app.post("/ohttp", express.raw({type: "message/ohttp-req", limit: "2mb"}), async (req, res) => {
    res.set("Cache-Control", "no-store");
    let opened, inner;
    try {
      opened = await gateway.open(req.body);
      inner = decodeRequest(opened.request);
    } catch { return res.status(400).type("text/plain").send("Bad encapsulated request"); }
    const seal = (response) => res.status(200).type("message/ohttp-res").send(opened.seal(encodeResponse(response)));
    if (!inner.path.startsWith("/") || inner.path.startsWith("/ohttp")) return seal({status: 400, body: Buffer.from("Bad path")});
    const edgeHeaders = {};
    const ip = req.get("cf-connecting-ip");
    if (ip) edgeHeaders["cf-connecting-ip"] = ip;
    try {
      seal(await replay({port: innerPort, method: inner.method, path: inner.path, headers: inner.headers, body: inner.body, edgeHeaders}));
    } catch (error) {
      log(`oblivious request failed: ${error.message}`);
      seal({status: 502, body: Buffer.from("Gateway error")});
    }
  });
  return gateway;
}

module.exports = {installOhttpGateway, deriveGatewayKeys, createGateway, encapsulate, keyConfig, parseKeyConfig, keysDocument, SUITES,
  encodeRequest, decodeRequest, encodeResponse, decodeResponse, writeVarint};
