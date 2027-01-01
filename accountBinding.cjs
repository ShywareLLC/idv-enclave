"use strict";

// Which account a device registration belongs to, for the ledger API's
// browser approvals (core api/guard/websession.go).
//
// A browser writes to a tenant that names its app only as a registered
// device whose registration the account's attested phone approved. The
// registration is the one account-linked step (content writes then prove
// membership without naming the leaf), so the ledger API must know that the
// registration's enrollment is the same account's as the approval. The
// enclave, which sees the account when it enrolls "<tenant>/membership/<C>",
// signs that: account_sig over (scope, identity_hash, account_tag), where
// account_tag is the tag the consumer's server names the account by
// (@shyware/sdk twoListRoutes webSessionAccount):
//   base64url(sha256("shyware-web-session-account-v1\0" tenant "\0" uid)).
// uid is the sign-in's subject; for a Didit enrollment, the consumer's uid
// after its "<prefix>:" (diditSessionRoute names the account "<tenant>:<uid>").

const crypto = require("node:crypto");

const MEMBERSHIP = /^([a-z0-9][a-z0-9_-]{0,62})\/membership\/[0-9a-f]{64}$/;

function accountTag(tenant, uid) {
  return crypto.createHash("sha256").update(`shyware-web-session-account-v1\0${tenant}\0${uid}`).digest("base64url");
}

function accountBindingMessage(scope, identityHash, tag) {
  return Buffer.from(`shyware-membership-account-v1\0${scope}\0${identityHash}\0${tag}`, "utf8");
}

/** {account_tag, account_sig} for a membership scope, else {}. */
function accountBinding(scope, identityHash, uid, privateKey) {
  const m = MEMBERSHIP.exec(scope || "");
  if (!m || typeof uid !== "string" || !uid) return {};
  const tag = accountTag(m[1], uid);
  return { account_tag: tag, account_sig: crypto.sign(null, accountBindingMessage(scope, identityHash, tag), privateKey).toString("base64") };
}

/** The consumer's uid in a Didit user id ("<prefix>:<uid>", or the uid itself). */
function diditUid(userId) {
  const i = String(userId || "").indexOf(":");
  return i < 0 ? String(userId || "") : String(userId).slice(i + 1);
}

module.exports = { accountTag, accountBindingMessage, accountBinding, diditUid };
