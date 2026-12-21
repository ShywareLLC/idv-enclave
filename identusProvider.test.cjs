"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("node:zlib");
const { createIdentusProvider, newChallenge, statusBitSet } = require("./identusProvider.cjs");
const CHALLENGE = newChallenge();

const ISSUER = "did:prism:issuer";
const AGENT = "https://quorum.bigglom.com/cloud-agent";
const HOLDER_REF = "ab".repeat(32);
const DEVICE = "cd".repeat(32);
const SCOPE = "bigglom/voting/poll-1";

const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload) => `${b64u({ alg: "EdDSA" })}.${b64u(payload)}.sig`;
const statusList = (revokedIndexes) => {
  const bits = Buffer.alloc(16);
  for (const i of revokedIndexes) bits[i >> 3] |= 0x80 >> (i & 7);
  return zlib.gzipSync(bits).toString("base64url");
};

function fakeAgent({ status = "PresentationVerified", nonce, iss = ISSUER, holderRef = HOLDER_REF, revoked = [], statusUrl = `${AGENT}/credential-status/list-1`, aud = "bigglom", holder = "did:prism:holder", subject = "did:prism:holder", enveloped = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push([init.method, url, init.headers.apikey, init.body && JSON.parse(init.body)]);
    if (url.endsWith("/present-proof/presentations/invitation")) {
      return new Response(JSON.stringify({ presentationId: "p-1", status: "InvitationGenerated", invitation: { invitationUrl: "https://x/?_oob=abc" } }), { status: 201 });
    }
    if (url.includes("/present-proof/presentations/p-1")) {
      const vc = jwt({ iss, sub: subject, vc: { credentialSubject: { member: "bigglom", holder_ref: holderRef },
        credentialStatus: { type: "StatusList2021Entry", statusPurpose: "Revocation", statusListIndex: "5", statusListCredential: statusUrl } } });
      const presented = enveloped ? { "@context": "https://www.w3.org/ns/credentials/v2", type: "EnvelopedVerifiableCredential", id: `data:application/vc+jwt,${vc}` } : vc;
      const vp = jwt({ iss: holder, aud, nonce: nonce ?? CHALLENGE, vp: { verifiableCredential: [presented] } });
      return new Response(JSON.stringify({ presentationId: "p-1", status, data: [vp] }));
    }
    if (url.endsWith("/credential-status/list-1")) {
      return new Response(JSON.stringify({ type: ["VerifiableCredential", "StatusList2021Credential"], issuer: ISSUER, credentialSubject: { type: "StatusList2021", statusPurpose: "Revocation", encodedList: statusList(revoked) } }));
    }
    return new Response("{}", { status: 404 });
  };
  const provider = createIdentusProvider({
    agentFor: (t) => (t === "bigglom" ? { agentUrl: AGENT, apiKey: "k", schemaId: "https://s/schema" } : null),
    issuerDidFor: async (t) => (t === "bigglom" ? ISSUER : null),
    fetchImpl,
  });
  return { provider, calls };
}

const ask = { tenant: "bigglom", presentationId: "p-1", challenge: CHALLENGE };

test("the proof request carries only a random challenge and the tenant, and trusts only the tenant's issuer", async () => {
  const { provider, calls } = fakeAgent();
  assert.deepEqual(await provider.requestPresentation(ask), { presentationId: "p-1", invitationUrl: "https://x/?_oob=abc" });
  const [method, url, apikey, body] = calls[0];
  assert.deepEqual([method, url, apikey], ["POST", `${AGENT}/present-proof/presentations/invitation`, "k"]);
  assert.equal(body.options.challenge, CHALLENGE);
  assert.equal(body.options.domain, "bigglom");
  assert.deepEqual(body.proofs, [{ schemaId: "https://s/schema", trustIssuers: [ISSUER] }]);
  assert.ok(!JSON.stringify(body).includes(DEVICE) && !JSON.stringify(body).includes(SCOPE), "the agent learns neither the key nor the scope");
  assert.notEqual(newChallenge(), newChallenge());
});

test("a verified, unrevoked presentation for this request yields the holder_ref", async () => {
  const { provider } = fakeAgent({ revoked: [4, 6] });
  assert.equal(await provider.verifiedHolder(ask), HOLDER_REF);
});

test("refusals: pending, failed, another request, another audience, foreign issuer, revoked, foreign status list, unconfigured tenant", async () => {
  await assert.rejects(fakeAgent({ status: "RequestSent" }).provider.verifiedHolder(ask), (e) => e.code === "not_verified" && e.pending === true);
  await assert.rejects(fakeAgent({ status: "PresentationVerificationFailed" }).provider.verifiedHolder(ask), (e) => e.code === "not_verified" && e.pending === false);
  await assert.rejects(fakeAgent({ nonce: "00".repeat(32) }).provider.verifiedHolder(ask), { code: "challenge_mismatch" });
  await assert.rejects(fakeAgent().provider.verifiedHolder({ ...ask, challenge: newChallenge() }), { code: "challenge_mismatch" });
  await assert.rejects(fakeAgent().provider.verifiedHolder({ ...ask, challenge: undefined }), { code: "challenge_mismatch" });
  await assert.rejects(fakeAgent({ aud: "other-tenant" }).provider.verifiedHolder(ask), { code: "challenge_mismatch" });
  await assert.rejects(fakeAgent({ aud: null }).provider.verifiedHolder(ask), { code: "challenge_mismatch" });
  await assert.rejects(fakeAgent({ subject: "did:prism:someone-else" }).provider.verifiedHolder(ask), { code: "holder_mismatch" });
  await assert.rejects(fakeAgent({ holder: null }).provider.verifiedHolder(ask), { code: "not_verified" });
  await assert.rejects(fakeAgent({ iss: "did:prism:someone-else" }).provider.verifiedHolder(ask), { code: "no_credential" });
  await assert.rejects(fakeAgent({ holderRef: "short" }).provider.verifiedHolder(ask), { code: "no_credential" });
  await assert.rejects(fakeAgent({ revoked: [5] }).provider.verifiedHolder(ask), { code: "revoked" });
  await assert.rejects(fakeAgent({ statusUrl: "https://evil.example/credential-status/list-1" }).provider.verifiedHolder(ask), /not the tenant's agent/);
  await assert.rejects(fakeAgent().provider.verifiedHolder({ ...ask, tenant: "vaults-biz" }), { code: "tenant_unconfigured" });
});

test("a VC 2.0 enveloped credential (the Identus Swift SDK's form) yields the holder_ref", async () => {
  const { provider } = fakeAgent({ enveloped: true });
  assert.equal(await provider.verifiedHolder(ask), HOLDER_REF);
  const other = fakeAgent({ enveloped: true, subject: "did:prism:someone-else" });
  await assert.rejects(other.provider.verifiedHolder(ask), /issued to another holder/);
});

test("status bits are read most-significant first", () => {
  const list = statusList([0, 9]);
  assert.equal(statusBitSet(list, 0), true);
  assert.equal(statusBitSet(list, 1), false);
  assert.equal(statusBitSet(list, 9), true);
  assert.throws(() => statusBitSet(list, 10_000), /out of range/);
});
