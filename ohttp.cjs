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
// The HPKE key is derived from the service's Ed25519 signing key (RFC 9180
// DeriveKeyPair over an HKDF of its seed), so it lives exactly where that key
// does, needs no second secret, and changes only when the signing key does.
//
// Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.

const crypto = require("node:crypto");
const http = require("node:http");
const {CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes128Gcm} = require("@hpke/core");

const KEM = 0x0020, KDF = 0x0001, AEAD = 0x0001;
const NK = 16, NN = 12;
const REQUEST_LABEL = "message/bhttp request";
const RESPONSE_LABEL = "message/bhttp response";
const KEY_ID = 1;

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

const suite = new CipherSuite({kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm()});
const header = (keyId) => { const h = Buffer.alloc(7); h[0] = keyId; h.writeUInt16BE(KEM, 1); h.writeUInt16BE(KDF, 3); h.writeUInt16BE(AEAD, 5); return h; };
const infoFor = (keyId) => Buffer.concat([Buffer.from(REQUEST_LABEL), Buffer.from([0]), header(keyId)]);
const hkdfExtract = (salt, ikm) => crypto.createHmac("sha256", salt).update(ikm).digest();
const expand = (prk, info, length) =>
  crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest().subarray(0, length);

/** The key configuration clients pin: key ID, KEM, public key, then the one KDF/AEAD pair. */
function keyConfig(keyId, publicKey) {
  const c = Buffer.alloc(1 + 2 + 32 + 2 + 4);
  c[0] = keyId; c.writeUInt16BE(KEM, 1); Buffer.from(publicKey).copy(c, 3);
  c.writeUInt16BE(4, 35); c.writeUInt16BE(KDF, 37); c.writeUInt16BE(AEAD, 39);
  return c;
}

/**
 * The gateway key, derived from the Ed25519 signing key (a KeyObject):
 * DeriveKeyPair(HKDF-SHA256(seed, salt "populist-idv-ohttp", info "v1")).
 */
async function deriveGatewayKey(signingKey) {
  const seed = signingKey.export({type: "pkcs8", format: "der"}).subarray(-32);
  const ikm = crypto.hkdfSync("sha256", seed, "populist-idv-ohttp", "v1", 32);   // an ArrayBuffer
  const pair = await suite.kem.deriveKeyPair(ikm);
  const publicKey = Buffer.from(await suite.kem.serializePublicKey(pair.publicKey));
  return {keyId: KEY_ID, privateKey: pair.privateKey, publicKey, config: keyConfig(KEY_ID, publicKey)};
}

function createGateway({keyId, privateKey}, {nonce = () => crypto.randomBytes(Math.max(NN, NK))} = {}) {
  return {
    async open(encapsulated) {
      const buf = Buffer.from(encapsulated);
      if (buf.length < 7 + 32 + 16) throw new Error("request too short");
      if (buf[0] !== keyId) throw new Error("unknown key");
      if (buf.readUInt16BE(1) !== KEM || buf.readUInt16BE(3) !== KDF || buf.readUInt16BE(5) !== AEAD) throw new Error("unsupported suite");
      const enc = buf.subarray(7, 39), ciphertext = buf.subarray(39);
      const context = await suite.createRecipientContext({recipientKey: privateKey, enc, info: infoFor(keyId)});
      const request = Buffer.from(await context.open(ciphertext));
      const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), NK));
      return {
        request,
        seal(response) {
          const responseNonce = nonce();
          const prk = hkdfExtract(Buffer.concat([enc, responseNonce]), secret);
          const cipher = crypto.createCipheriv("aes-128-gcm", expand(prk, "key", NK), expand(prk, "nonce", NN));
          return Buffer.concat([responseNonce, cipher.update(response), cipher.final(), cipher.getAuthTag()]);
        }
      };
    }
  };
}

/** The client's side, for tests and tools: seal a request, open its response. */
async function encapsulate(config, request) {
  const keyId = config[0], publicKey = await suite.kem.deserializePublicKey(config.subarray(3, 35));
  const context = await suite.createSenderContext({recipientPublicKey: publicKey, info: infoFor(keyId)});
  const enc = Buffer.from(context.enc);
  const sealed = Buffer.concat([header(keyId), enc, Buffer.from(await context.seal(request))]);
  const secret = Buffer.from(await context.export(Buffer.from(RESPONSE_LABEL), NK));
  return {
    sealed,
    open(response) {
      const responseNonce = response.subarray(0, Math.max(NN, NK)), body = response.subarray(Math.max(NN, NK));
      const prk = hkdfExtract(Buffer.concat([enc, responseNonce]), secret);
      const decipher = crypto.createDecipheriv("aes-128-gcm", expand(prk, "key", NK), expand(prk, "nonce", NN));
      decipher.setAuthTag(body.subarray(body.length - 16));
      return Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()]);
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
 * innerPort: the loopback-only listener that serves the same app.
 */
function installOhttpGateway(app, {key, innerPort, express, log = (m) => console.warn(m)}) {
  const gateway = createGateway(key);
  const keysBody = Buffer.concat([Buffer.from([0, key.config.length]), key.config]);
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

module.exports = {installOhttpGateway, deriveGatewayKey, createGateway, encapsulate, keyConfig,
  encodeRequest, decodeRequest, encodeResponse, decodeResponse, writeVarint};
