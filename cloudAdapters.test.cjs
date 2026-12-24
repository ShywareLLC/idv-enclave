"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Module = require("node:module");
const Database = require("better-sqlite3");

// Fake SDK packages, served in place of the real ones for this test only.
const fakes = {};
const realLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (Object.hasOwn(fakes, request)) return fakes[request];
  return realLoad.call(this, request, parent, isMain);
};
const { createSecretStore, createObjectStore, fromEnv } = require("./cloudAdapters.cjs");
const { createAuditChain, recomputeHead } = require("./auditChain.cjs");

async function names(bucket) {
  const out = [];
  for await (const n of bucket.list()) out.push(n);
  return out;
}

test("memory objects: put, get with metadata, list, idempotent delete", async () => {
  const b = createObjectStore("memory")("audit");
  await b.put("a.json", Buffer.from("{}"), { contentType: "application/json", metadata: { "chain-seq": "1" } });
  assert.equal((await b.get("a.json")).toString(), "{}");
  assert.deepEqual((await b.getWithMetadata("a.json")).metadata, { "chain-seq": "1" });
  assert.equal(await b.get("missing"), null);
  assert.deepEqual(await names(b), ["a.json"]);
  await b.del("a.json");
  await b.del("a.json");
  assert.equal(await b.get("a.json"), null);
});

test("the audit chain written through an adapter verifies from storage alone", async () => {
  const bucket = createObjectStore("memory")("audit");
  const key = crypto.generateKeyPairSync("ml-dsa-65");
  const chain = createAuditChain(new Database(":memory:"), {
    privateKey: key.privateKey,
    put: ({ objectName, body, contentType, opcMeta }) => bucket.put(objectName, body, { contentType, metadata: opcMeta }),
  });
  for (const n of ["a", "b", "c"]) await chain.append(`${n}.json`, JSON.stringify({ n }));
  const objects = [];
  for await (const name of bucket.list()) {
    const got = await bucket.getWithMetadata(name);
    objects.push({ objectName: name, body: got.body, seq: Number(got.metadata["chain-seq"]) });
  }
  assert.deepEqual(recomputeHead(objects), { seq: 3, head: chain.head().head });
});

test("unknown backends are refused, including prototype names", () => {
  assert.throws(() => createSecretStore("vault"), /SECRETS_BACKEND/);
  assert.throws(() => createSecretStore("constructor"), /SECRETS_BACKEND/);
  assert.throws(() => createObjectStore("gcs"), /STORAGE_BACKEND/);
  assert.throws(() => createObjectStore("toString"), /STORAGE_BACKEND/);
  assert.throws(() => createObjectStore("oci", {}), /namespace/);
});

test("env secrets read a named variable and refuse an unset one", async () => {
  const s = createSecretStore("env", { env: { DIDIT_KEY_X: "k1" } });
  assert.equal(await s.get("DIDIT_KEY_X"), "k1");
  await assert.rejects(s.get("NOPE"), /not set/);
});

test("gcp secrets: metadata-server token, then Secret Manager access, no SDK", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push([url, init.headers]);
    if (url.startsWith("http://metadata.google.internal")) return new Response(JSON.stringify({ access_token: "tok" }));
    return new Response(JSON.stringify({ payload: { data: Buffer.from("didit-key").toString("base64") } }));
  };
  const s = createSecretStore("gcp", { fetchImpl });
  assert.equal(await s.get("projects/p1/secrets/didit"), "didit-key");
  assert.equal(calls[0][1]["Metadata-Flavor"], "Google");
  assert.equal(calls[1][0], "https://secretmanager.googleapis.com/v1/projects/p1/secrets/didit/versions/latest:access");
  assert.equal(calls[1][1].Authorization, "Bearer tok");
  await assert.rejects(s.get("didit"), /projects\/<p>/);
});

test("oci: instance principal, secret bundle decoding, metadata prefix, 404 as missing", async () => {
  const seen = [];
  fakes["oci-common"] = { InstancePrincipalsAuthenticationDetailsProviderBuilder: class { async build() { return "instance-auth"; } },
    ConfigFileAuthenticationDetailsProvider: class {} };
  fakes["oci-secrets"] = { SecretsClient: class { constructor(o) { seen.push(["secrets", o.authenticationDetailsProvider]); }
    async getSecretBundle({ secretId }) { return { secretBundle: { secretBundleContent: { content: Buffer.from(`key-for-${secretId}`).toString("base64") } } }; } } };
  const store = new Map();
  fakes["oci-objectstorage"] = { ObjectStorageClient: class {
    async putObject(o) { seen.push(["put", o.namespaceName, o.bucketName]); store.set(o.objectName, o); }
    async getObject(o) {
      const x = store.get(o.objectName);
      if (!x) throw Object.assign(new Error("ObjectNotFound"), { statusCode: 404 });
      return { value: (async function* () { yield x.putObjectBody; })(), opcMeta: Object.fromEntries(Object.entries(x.opcMeta || {}).map(([k, v]) => [`opc-meta-${k}`, v])) };
    }
    async deleteObject(o) { if (!store.delete(o.objectName)) throw Object.assign(new Error("ObjectNotFound"), { statusCode: 404 }); }
    async listObjects() { return { listObjects: { objects: [...store.keys()].map((name) => ({ name })) } }; }
  } };
  const { secrets, objects } = fromEnv({ AUDIT_LOG_NAMESPACE: "ns1" });
  assert.equal(await secrets.get("ocid1.vaultsecret.x"), "key-for-ocid1.vaultsecret.x");
  assert.deepEqual(seen[0], ["secrets", "instance-auth"]);
  const b = objects("populist-didit-audit-log");
  await b.put("r.json", Buffer.from("{\"a\":1}"), { contentType: "application/json", metadata: { "chain-seq": "7" } });
  assert.deepEqual(seen.at(-1), ["put", "ns1", "populist-didit-audit-log"]);
  const got = await b.getWithMetadata("r.json");
  assert.equal(got.body.toString(), "{\"a\":1}");
  assert.deepEqual(got.metadata, { "chain-seq": "7" });
  assert.equal(await b.get("gone.json"), null);
  await b.del("r.json");
  await b.del("r.json"); // already gone: done, not an error
  assert.deepEqual(await names(b), []);
});

test("s3: commands, metadata, missing keys and an S3-compatible endpoint", async () => {
  const sent = [];
  const objs = new Map();
  class Cmd { constructor(input) { this.input = input; } }
  fakes["@aws-sdk/client-s3"] = {
    S3Client: class { constructor(o) { sent.push(["client", o]); }
      async send(cmd) {
        const { Bucket, Key } = cmd.input;
        sent.push([cmd.constructor.name, Bucket, Key]);
        if (cmd.constructor.name === "PutObjectCommand") { objs.set(Key, cmd.input); return {}; }
        if (cmd.constructor.name === "GetObjectCommand") {
          const o = objs.get(Key);
          if (!o) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
          return { Body: { transformToByteArray: async () => new Uint8Array(o.Body) }, Metadata: o.Metadata };
        }
        if (cmd.constructor.name === "DeleteObjectCommand") { objs.delete(Key); return {}; }
        return { Contents: [...objs.keys()].map((k) => ({ Key: k })), IsTruncated: false };
      } },
    PutObjectCommand: class PutObjectCommand extends Cmd {}, GetObjectCommand: class GetObjectCommand extends Cmd {},
    DeleteObjectCommand: class DeleteObjectCommand extends Cmd {}, ListObjectsV2Command: class ListObjectsV2Command extends Cmd {},
  };
  const b = createObjectStore("s3", { endpoint: "https://acct.r2.cloudflarestorage.com" })("audit");
  await b.put("x.json", Buffer.from("hi"), { metadata: { "chain-seq": "2" } });
  assert.deepEqual(sent[0], ["client", { endpoint: "https://acct.r2.cloudflarestorage.com", forcePathStyle: true }]);
  assert.deepEqual(await b.getWithMetadata("x.json"), { body: Buffer.from("hi"), metadata: { "chain-seq": "2" } });
  assert.equal(await b.get("nope.json"), null);
  assert.deepEqual(await names(b), ["x.json"]);
  await b.del("x.json");
  assert.equal(await b.get("x.json"), null);
});

test("a backend whose SDK isn't installed says which package to install", async () => {
  delete fakes["@aws-sdk/client-secrets-manager"];
  await assert.rejects(createSecretStore("aws").get("arn:x"), /npm install @aws-sdk\/client-secrets-manager/);
});
