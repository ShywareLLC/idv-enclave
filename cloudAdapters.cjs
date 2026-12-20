"use strict";

// cloudAdapters.cjs -- where the enclave keeps secrets and objects, by cloud.
//
// Nothing in the protocol depends on the cloud: the scope policy, enrollment,
// the audit chain and the two-list gate are plain Node, and the hardware
// report (/attestation) is AMD SEV-SNP's own, on any SEV-SNP host. Only these
// two things differ by provider:
//
//   secrets  get(ref) -> string       the Didit API keys
//     oci    ref = secret OCID        instance principal (no static credential)
//     aws    ref = secret ARN or name instance role (@aws-sdk/client-secrets-manager)
//     gcp    ref = projects/<p>/secrets/<s>[/versions/<v>]   metadata-server token, no SDK
//     env    ref = environment variable name (development only)
//
//   objects  bucket(name) -> { put(name, body, {contentType, metadata}), get(name) -> Buffer|null,
//                              getWithMetadata(name) -> {body, metadata}|null,
//                              del(name), list() -> async iterable of names }
//     oci    OCI Object Storage, instance principal; needs the namespace
//     s3     S3 or an S3-compatible store (R2, MinIO via endpoint); instance
//            role or the default credential chain (@aws-sdk/client-s3)
//     memory in process (tests)
//
// The AWS SDK packages are loaded only when that backend is chosen; install
// them on hosts that use it.

function load(pkg, backend) {
  try {
    return require(pkg);
  } catch {
    throw new Error(`The ${backend} backend needs the ${pkg} package (npm install ${pkg})`);
  }
}

async function streamToBuffer(stream) {
  if (!stream) return Buffer.alloc(0);
  if (Buffer.isBuffer(stream)) return stream;
  if (typeof stream.transformToByteArray === "function") return Buffer.from(await stream.transformToByteArray());
  if (typeof stream.getReader === "function") {
    const reader = stream.getReader();
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  }
  const chunks = [];
  for await (const chunk of stream) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

// ---- OCI ------------------------------------------------------------------

// auth "instance" (the VM's own identity, as deployed) or "config" (~/.oci/config,
// for operator tools such as verify-audit-chain.cjs)
const ociProviders = {};
async function ociAuth(auth = "instance") {
  if (!ociProviders[auth]) {
    const common = load("oci-common", "oci");
    ociProviders[auth] = auth === "config"
      ? new common.ConfigFileAuthenticationDetailsProvider()
      : await new common.InstancePrincipalsAuthenticationDetailsProviderBuilder().build();
  }
  return ociProviders[auth];
}

function ociSecrets() {
  let client = null;
  return {
    async get(ref) {
      if (!client) client = new (load("oci-secrets", "oci").SecretsClient)({ authenticationDetailsProvider: await ociAuth() });
      const r = await client.getSecretBundle({ secretId: ref });
      return Buffer.from(r.secretBundle.secretBundleContent.content, "base64").toString("utf8");
    },
  };
}

function ociObjects({ namespace, auth } = {}) {
  if (!namespace) throw new Error("The oci object store needs a namespace (AUDIT_LOG_NAMESPACE)");
  let client = null;
  const c = async () => (client ||= new (load("oci-objectstorage", "oci").ObjectStorageClient)({ authenticationDetailsProvider: await ociAuth(auth) }));
  // OCI reports user metadata with its header prefix on reads.
  const meta = (m) => Object.fromEntries(Object.entries(m || {}).map(([k, v]) => [k.replace(/^opc-meta-/, ""), v]));
  return (bucketName) => ({
    async put(objectName, body, { contentType, metadata } = {}) {
      await (await c()).putObject({ namespaceName: namespace, bucketName, objectName, putObjectBody: body, contentType, opcMeta: metadata });
    },
    async get(objectName) {
      return (await this.getWithMetadata(objectName))?.body ?? null;
    },
    async getWithMetadata(objectName) {
      try {
        const r = await (await c()).getObject({ namespaceName: namespace, bucketName, objectName });
        return { body: await streamToBuffer(r.value), metadata: meta(r.opcMeta) };
      } catch (e) {
        if (e.statusCode === 404) return null;
        throw e;
      }
    },
    async del(objectName) {
      try {
        await (await c()).deleteObject({ namespaceName: namespace, bucketName, objectName });
      } catch (e) {
        if (e.statusCode !== 404) throw e; // already gone is done
      }
    },
    async *list() {
      let start;
      do {
        const page = await (await c()).listObjects({ namespaceName: namespace, bucketName, start });
        for (const o of page.listObjects.objects) yield o.name;
        start = page.listObjects.nextStartWith;
      } while (start);
    },
  });
}

// ---- AWS / S3 -------------------------------------------------------------

function awsSecrets({ region } = {}) {
  let client = null;
  return {
    async get(ref) {
      const sm = load("@aws-sdk/client-secrets-manager", "aws");
      client ||= new sm.SecretsManagerClient(region ? { region } : {});
      const r = await client.send(new sm.GetSecretValueCommand({ SecretId: ref }));
      return r.SecretString ?? Buffer.from(r.SecretBinary).toString("utf8");
    },
  };
}

function s3Objects({ region, endpoint, forcePathStyle } = {}) {
  let client = null;
  const s3 = () => load("@aws-sdk/client-s3", "s3");
  const c = () => (client ||= new (s3().S3Client)({ ...(region ? { region } : {}), ...(endpoint ? { endpoint, forcePathStyle: forcePathStyle ?? true } : {}) }));
  const missing = (e) => e?.name === "NoSuchKey" || e?.name === "NotFound" || e?.$metadata?.httpStatusCode === 404;
  return (Bucket) => ({
    async put(Key, Body, { contentType, metadata } = {}) {
      await c().send(new (s3().PutObjectCommand)({ Bucket, Key, Body, ContentType: contentType, Metadata: metadata }));
    },
    async get(Key) {
      return (await this.getWithMetadata(Key))?.body ?? null;
    },
    async getWithMetadata(Key) {
      try {
        const r = await c().send(new (s3().GetObjectCommand)({ Bucket, Key }));
        return { body: await streamToBuffer(r.Body), metadata: { ...(r.Metadata || {}) } };
      } catch (e) {
        if (missing(e)) return null;
        throw e;
      }
    },
    async del(Key) {
      await c().send(new (s3().DeleteObjectCommand)({ Bucket, Key })); // S3 deletes are idempotent
    },
    async *list() {
      let ContinuationToken;
      do {
        const page = await c().send(new (s3().ListObjectsV2Command)({ Bucket, ContinuationToken }));
        for (const o of page.Contents || []) yield o.Key;
        ContinuationToken = page.IsTruncated ? page.NextContinuationToken : undefined;
      } while (ContinuationToken);
    },
  });
}

// ---- GCP ------------------------------------------------------------------

function gcpSecrets({ fetchImpl = globalThis.fetch } = {}) {
  return {
    async get(ref) {
      const name = /\/versions\//.test(ref) ? ref : `${ref}/versions/latest`;
      if (!/^projects\/[^/]+\/secrets\/[^/]+\/versions\/[^/]+$/.test(name)) throw new Error("A gcp secret ref is projects/<p>/secrets/<s>[/versions/<v>]");
      const t = await fetchImpl("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", { headers: { "Metadata-Flavor": "Google" } });
      if (!t.ok) throw new Error(`GCP metadata token: HTTP ${t.status}`);
      const { access_token } = await t.json();
      const r = await fetchImpl(`https://secretmanager.googleapis.com/v1/${name}:access`, { headers: { Authorization: `Bearer ${access_token}` } });
      if (!r.ok) throw new Error(`GCP Secret Manager: HTTP ${r.status}`);
      return Buffer.from((await r.json()).payload.data, "base64").toString("utf8");
    },
  };
}

// ---- development / tests --------------------------------------------------

function envSecrets({ env = process.env } = {}) {
  return {
    async get(ref) {
      if (typeof env[ref] !== "string" || !env[ref]) throw new Error(`Secret ${ref} is not set in the environment`);
      return env[ref];
    },
  };
}

function memoryObjects() {
  const buckets = new Map();
  return (name) => {
    if (!buckets.has(name)) buckets.set(name, new Map());
    const b = buckets.get(name);
    return {
      async put(key, body, { contentType, metadata } = {}) { b.set(key, { body: Buffer.from(body), contentType, metadata: { ...(metadata || {}) } }); },
      async get(key) { return b.has(key) ? Buffer.from(b.get(key).body) : null; },
      async getWithMetadata(key) { return b.has(key) ? { body: Buffer.from(b.get(key).body), metadata: { ...b.get(key).metadata } } : null; },
      async del(key) { b.delete(key); },
      async *list() { for (const k of [...b.keys()].sort()) yield k; },
    };
  };
}

// ---- selection ------------------------------------------------------------

const SECRETS = { oci: ociSecrets, aws: awsSecrets, gcp: gcpSecrets, env: envSecrets };
const OBJECTS = { oci: ociObjects, s3: s3Objects, memory: memoryObjects };

function createSecretStore(backend = "oci", options = {}) {
  if (!Object.hasOwn(SECRETS, backend)) throw new Error(`Unknown SECRETS_BACKEND "${backend}" (oci, aws, gcp or env)`);
  return SECRETS[backend](options);
}

function createObjectStore(backend = "oci", options = {}) {
  if (!Object.hasOwn(OBJECTS, backend)) throw new Error(`Unknown STORAGE_BACKEND "${backend}" (oci, s3 or memory)`);
  return OBJECTS[backend](options);
}

/** The adapters this process uses, from its environment. */
function fromEnv(env = process.env) {
  return {
    secrets: createSecretStore(env.SECRETS_BACKEND || "oci", { region: env.AWS_REGION }),
    objects: createObjectStore(env.STORAGE_BACKEND || "oci", {
      namespace: env.AUDIT_LOG_NAMESPACE, region: env.AWS_REGION, endpoint: env.S3_ENDPOINT || undefined,
    }),
  };
}

module.exports = { createSecretStore, createObjectStore, fromEnv, streamToBuffer };
