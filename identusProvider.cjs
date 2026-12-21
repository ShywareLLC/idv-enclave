"use strict";

// identusProvider.cjs -- enrollment for tenants whose holders carry Identus
// verifiable credentials (on-chain identity.provider "identus").
//
//   1. requestPresentation: the enclave asks the tenant's Cloud Agent for a
//      connectionless proof request with a random challenge. The enclave
//      alone keeps what the challenge stands for (tenant, scope, device key;
//      identusAdmission.cjs), so the agent's records can't be matched to a
//      key on the ledger, or to a poll.
//   2. The holder's wallet answers it (DIDComm, out of band).
//   3. verifiedHolder: the agent must report PresentationVerified (holder and
//      issuer signatures, trusted issuer). The enclave then checks for itself
//      that the presentation carries this challenge and names the tenant as
//      audience, that its signer is the credential's subject, that the
//      credential's issuer is the tenant's on-chain issuer_did, and that the
//      credential is not revoked (its status list, fetched from the tenant's
//      own agent), and returns the credential's holder_ref.
//   4. The caller checks the holder_ref belongs to the person at the
//      Didit-enrolled device (identusAdmission.cjs) and signs the same
//      per-person statement as for Didit.

const crypto = require("node:crypto");
const zlib = require("node:zlib");

const HEX32 = /^[0-9a-f]{64}$/;

/** A proof request's challenge: random, so it says nothing about the request. */
const newChallenge = () => crypto.randomBytes(32).toString("hex");

function jwtPayload(jwt) {
  const parts = String(jwt || "").split(".");
  if (parts.length !== 3) throw new Error("not a JWT");
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
}

// A presented credential is a bare JWT, a VC 2.0 enveloped credential
// ({"type":"EnvelopedVerifiableCredential","id":"data:application/vc+jwt,<jwt>"},
// what the Identus Swift SDK sends), or a plain JSON credential.
const ENVELOPE = /^data:application\/vc\+jwt,/;
function credentialPayload(c) {
  if (typeof c === "string") return jwtPayload(c);
  if (c && typeof c.id === "string" && ENVELOPE.test(c.id)) return jwtPayload(c.id.replace(ENVELOPE, ""));
  return c && typeof c === "object" ? c : null;
}

/** StatusList2021 / BitstringStatusList: is bit `index` set? (MSB first) */
function statusBitSet(encodedList, index) {
  const bits = zlib.gunzipSync(Buffer.from(encodedList, "base64url"));
  const byte = index >> 3;
  if (!Number.isInteger(index) || index < 0 || byte >= bits.length) throw new Error("status index out of range");
  return (bits[byte] & (0x80 >> (index & 7))) !== 0;
}

/**
 * @param {object} o
 * @param {(tenant) => {agentUrl, apiKey, schemaId?}|null} o.agentFor  the tenant's Cloud Agent
 * @param {(tenant) => Promise<string|null>} o.issuerDidFor           identity.issuer_did, from the ledger
 */
function createIdentusProvider({ agentFor, issuerDidFor, fetchImpl = globalThis.fetch }) {
  async function call(agent, method, path, body) {
    const r = await fetchImpl(agent.agentUrl.replace(/\/$/, "") + path, {
      method, headers: { apikey: agent.apiKey, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000),
    });
    const json = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(`Identus agent ${method} ${path}: HTTP ${r.status}`), { status: r.status });
    return json;
  }
  function agentOf(tenant) {
    const agent = agentFor(tenant);
    if (!agent?.agentUrl || !agent.apiKey) throw Object.assign(new Error(`No Identus agent configured for tenant ${tenant}`), { code: "tenant_unconfigured" });
    return agent;
  }

  async function notRevoked(agent, vc) {
    const statuses = [].concat(vc.credentialStatus || []);
    for (const s of statuses) {
      const url = s.statusListCredential;
      // only the tenant's own agent is asked; a credential pointing elsewhere is refused
      const base = agent.publicUrl || agent.agentUrl;
      if (typeof url !== "string" || !url.startsWith(base.replace(/\/$/, "") + "/")) throw new Error("credential status list is not the tenant's agent");
      const path = url.slice(base.replace(/\/$/, "").length);
      const list = await call(agent, "GET", path);
      const listVc = typeof list === "string" ? jwtPayload(list).vc : (list.credentialSubject ? list : list.vc || (list.jwt ? jwtPayload(list.jwt).vc : null));
      const encoded = listVc?.credentialSubject?.encodedList;
      if (typeof encoded !== "string") throw new Error("status list unreadable");
      if (statusBitSet(encoded, Number(s.statusListIndex))) throw Object.assign(new Error("credential revoked"), { code: "revoked" });
    }
  }

  return {
    async requestPresentation({ tenant, challenge }) {
      const agent = agentOf(tenant);
      const issuerDid = await issuerDidFor(tenant);
      if (!issuerDid) throw Object.assign(new Error(`Tenant ${tenant} names no issuer_did`), { code: "tenant_unconfigured" });
      const rec = await call(agent, "POST", "/present-proof/presentations/invitation", {
        credentialFormat: "JWT", goalCode: "present-vp", goal: `Prove membership of ${tenant}`,
        options: { challenge, domain: tenant },
        proofs: [{ ...(agent.schemaId ? { schemaId: agent.schemaId } : {}), trustIssuers: [issuerDid] }],
      });
      return { presentationId: rec.presentationId, invitationUrl: rec.invitation?.invitationUrl || null };
    },

    async verifiedHolder({ tenant, presentationId, challenge }) {
      const agent = agentOf(tenant);
      const issuerDid = await issuerDidFor(tenant);
      if (!issuerDid) throw Object.assign(new Error(`Tenant ${tenant} names no issuer_did`), { code: "tenant_unconfigured" });
      const rec = await call(agent, "GET", `/present-proof/presentations/${encodeURIComponent(presentationId)}`);
      if (rec.status !== "PresentationVerified" && rec.status !== "PresentationAccepted") {
        throw Object.assign(new Error(`presentation is ${rec.status || "unknown"}`), { code: "not_verified", pending: !/Failed|Rejected|ProblemReport/.test(rec.status || "") });
      }
      const vpJwt = [].concat(rec.data || [])[0];
      const vp = jwtPayload(vpJwt);
      if (typeof challenge !== "string" || vp.nonce !== challenge) throw Object.assign(new Error("presentation answers another request"), { code: "challenge_mismatch" });
      // The audience is required: the request names the tenant as its domain.
      if ([].concat(vp.aud ?? []).every((a) => a !== tenant)) throw Object.assign(new Error("presentation is not addressed to this tenant"), { code: "challenge_mismatch" });
      // Holder binding, checked here rather than trusted to the agent: the
      // presentation's signer must be the credential's subject, so a holder
      // can't present a credential issued to someone else's DID.
      const holderDid = vp.iss;
      if (typeof holderDid !== "string" || !holderDid.startsWith("did:")) throw Object.assign(new Error("presentation names no holder"), { code: "not_verified" });
      const creds = [].concat(vp.vp?.verifiableCredential || []);
      for (const c of creds) {
        const p = credentialPayload(c);
        if (!p) continue;
        const vc = p.vc || p;
        const iss = p.iss || (typeof vc.issuer === "string" ? vc.issuer : vc.issuer?.id);
        if (iss !== issuerDid) continue;
        const subject = p.sub || vc.credentialSubject?.id;
        if (subject !== holderDid) throw Object.assign(new Error("credential was issued to another holder"), { code: "holder_mismatch" });
        const holderRef = vc.credentialSubject?.holder_ref;
        if (!HEX32.test(holderRef || "")) continue;
        if (p.exp && p.exp * 1000 < Date.now()) throw Object.assign(new Error("credential expired"), { code: "expired" });
        await notRevoked(agent, vc);
        return holderRef;
      }
      throw Object.assign(new Error("no credential from the tenant's issuer with a holder_ref"), { code: "no_credential" });
    },
  };
}

/** The identity key a holder_ref stands for, as a document number does for Didit. */
const identusDocumentKey = (tenant, holderRef) => `identus:${tenant}:${holderRef}`;

module.exports = { createIdentusProvider, newChallenge, statusBitSet, identusDocumentKey, jwtPayload };
