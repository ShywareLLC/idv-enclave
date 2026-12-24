#!/usr/bin/env node
// Checks the audit bucket against a witnessed head (auditChain.cjs).
//
//   node verify-audit-chain.cjs --bucket <bucket> --head <witnessed head .json> [--pubkey <enclave ML-DSA-65 hex>]
//        [--backend oci|s3] [--namespace <ns> (oci)] [--endpoint <url> (s3)]
//
// The head file is the payload the TSA witness timestamped (tsa-witness-evidence,
// enclave-audit-seq<N>.json): { seq, head, at, signature }. Reads every object
// carrying chain-seq metadata with the caller's own credentials (~/.oci/config on
// OCI; the default AWS credential chain on S3),
// recomputes the chain up to that seq and reports whether it reproduces the
// head. Objects written before the chain existed carry no sequence and are
// outside it. Heads witnessed before 2026-12-24 carry the enclave's former
// Ed25519 signature: check those with this file as of idv-enclave a553d22.
const crypto = require("node:crypto");
const fs = require("node:fs");
const { createObjectStore } = require("./cloudAdapters.cjs");
const { recomputeHead, headMessage } = require("./auditChain.cjs");

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith("--") ? [...acc, [a.slice(2), all[i + 1]]] : acc), []));
const backend = args.backend || "oci";
if (!args.bucket || !args.head || (backend === "oci" && !args.namespace)) {
  console.error("usage: verify-audit-chain.cjs --bucket <bucket> --head <head.json> [--pubkey <hex>] [--backend oci|s3] [--namespace <ns>] [--endpoint <url>]");
  process.exit(2);
}

async function main() {
  const witnessed = JSON.parse(fs.readFileSync(args.head, "utf8"));
  if (args.pubkey) {
    const pq = require("./pqKey.cjs");
    const ok = pq.verify(pq.publicKeyFromHex(args.pubkey.trim().toLowerCase(), "--pubkey"), headMessage(witnessed.seq, witnessed.head, witnessed.at), witnessed.signature, "hex");
    console.log(`head signature: ${ok ? "valid" : "INVALID"}`);
    if (!ok) process.exit(1);
  }
  const bucket = createObjectStore(backend, { namespace: args.namespace, auth: "config", endpoint: args.endpoint, region: process.env.AWS_REGION })(args.bucket);
  const objects = [];
  for await (const name of bucket.list()) {
    const got = await bucket.getWithMetadata(name);
    const seq = Number(got?.metadata?.["chain-seq"]);
    if (!Number.isInteger(seq) || seq < 1 || seq > witnessed.seq) continue;
    objects.push({ objectName: name, body: got.body, seq });
  }
  try {
    const computed = recomputeHead(objects);
    const ok = computed.seq === witnessed.seq && computed.head === witnessed.head;
    console.log(ok ? `chain reproduces witnessed head ${witnessed.seq}` : `MISMATCH: bucket gives ${computed.seq}/${computed.head}, witnessed ${witnessed.seq}/${witnessed.head}`);
    process.exit(ok ? 0 : 1);
  } catch (err) {
    console.log(`MISMATCH: ${err.message}`);
    process.exit(1);
  }
}

main().catch((err) => { console.error(err.message); process.exit(2); });
