#!/usr/bin/env node
// Checks the audit bucket against a witnessed head (auditChain.cjs).
//
//   node verify-audit-chain.cjs --namespace <ns> --bucket <bucket> --head <witnessed head .json> [--pubkey <enclave Ed25519 hex>]
//
// The head file is the payload the TSA witness timestamped (tsa-witness-evidence,
// enclave-audit-seq<N>.json): { seq, head, at, signature }. Reads every object
// carrying opc-meta-chain-seq with the caller's OCI credentials (~/.oci/config),
// recomputes the chain up to that seq and reports whether it reproduces the
// head. Objects written before the chain existed carry no sequence and are
// outside it.
const crypto = require("node:crypto");
const fs = require("node:fs");
const common = require("oci-common");
const objectstorage = require("oci-objectstorage");
const { recomputeHead, headMessage } = require("./auditChain.cjs");

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith("--") ? [...acc, [a.slice(2), all[i + 1]]] : acc), []));
if (!args.namespace || !args.bucket || !args.head) {
  console.error("usage: verify-audit-chain.cjs --namespace <ns> --bucket <bucket> --head <head.json> [--pubkey <hex>]");
  process.exit(2);
}

async function main() {
  const witnessed = JSON.parse(fs.readFileSync(args.head, "utf8"));
  if (args.pubkey) {
    const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(args.pubkey, "hex")]), format: "der", type: "spki" });
    const ok = crypto.verify(null, Buffer.from(headMessage(witnessed.seq, witnessed.head, witnessed.at)), key, Buffer.from(witnessed.signature, "hex"));
    console.log(`head signature: ${ok ? "valid" : "INVALID"}`);
    if (!ok) process.exit(1);
  }
  const client = new objectstorage.ObjectStorageClient({ authenticationDetailsProvider: new common.ConfigFileAuthenticationDetailsProvider() });
  const objects = [];
  let start;
  do {
    const page = await client.listObjects({ namespaceName: args.namespace, bucketName: args.bucket, start });
    for (const { name } of page.listObjects.objects) {
      const got = await client.getObject({ namespaceName: args.namespace, bucketName: args.bucket, objectName: name });
      // The SDK reports metadata with its header prefix on reads (opc-meta-chain-seq).
      const seq = Number(got.opcMeta?.["opc-meta-chain-seq"] ?? got.opcMeta?.["chain-seq"]);
      if (!Number.isInteger(seq) || seq < 1 || seq > witnessed.seq) continue;
      const chunks = [];
      for await (const chunk of got.value) chunks.push(Buffer.from(chunk));
      objects.push({ objectName: name, body: Buffer.concat(chunks), seq });
    }
    start = page.listObjects.nextStartWith;
  } while (start);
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
