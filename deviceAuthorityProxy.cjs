"use strict";
// The device authority (core shyware-api --role device-authority) runs on this
// VM beside the enclave, on loopback. The ingress relay reaches it through the
// enclave's TLS port at /device-authority/*: the request streams through
// unchanged (mounted before the JSON parser), the prefix is dropped, and the
// reply streams back. The authority itself serves only /health, the attest
// routes and its bearer-gated outbox, so nothing else is reachable this way.
const http = require("http");

const PREFIX = "/device-authority";
const HOP = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection", "te", "trailer", "host"]);

function deviceAuthorityProxy(target) {
  if (!target) return null;
  const base = new URL(target);
  if (base.protocol !== "http:" || !["127.0.0.1", "localhost", "::1"].includes(base.hostname)) {
    throw new Error("DEVICE_AUTHORITY_URL must be a loopback http URL");
  }
  return function (req, res, next) {
    if (req.url !== PREFIX && !req.url.startsWith(PREFIX + "/")) return next();
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k.toLowerCase())) headers[k] = v;
    const upstream = http.request({ host: base.hostname, port: base.port, method: req.method,
      path: req.url.slice(PREFIX.length) || "/", headers }, (up) => {
      const out = {};
      for (const [k, v] of Object.entries(up.headers)) if (!HOP.has(k.toLowerCase())) out[k] = v;
      res.writeHead(up.statusCode, out);
      up.pipe(res);
    });
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "device authority unreachable" }));
    });
    req.pipe(upstream);
  };
}

module.exports = { deviceAuthorityProxy, PREFIX };
