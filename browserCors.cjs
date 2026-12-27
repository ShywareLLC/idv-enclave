"use strict";

// browserCors.cjs -- CORS for the routes a consumer's web page calls directly.
// Each is self-authenticating: a device secret's HMAC (/attest), a one-time
// enrollment secret (/device-secret/enroll), a wallet signature
// (/enroll/wallet), a holder's verified presentation (/identus/*) or an
// enrollment plus the spend key's proof (/notes/address). None
// reads cookies, so any origin may call them, without credentials. The
// consumer's server never has to relay them, and never sees what they carry.

const BROWSER_ROUTES = new Set([
  "/device-secret/enroll",
  "/attest",
  "/enroll/wallet",
  "/enroll/oidc",
  "/identus/presentation-request",
  "/identus/attest",
  "/notes/address",
  "/entry/owner",
]);

const HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "600",
};

function browserCors(req, res, next) {
  if (!BROWSER_ROUTES.has(req.path)) return next();
  res.set(HEADERS);
  if (req.method === "OPTIONS") return res.sendStatus(204);
  return next();
}

module.exports = { browserCors, BROWSER_ROUTES };
