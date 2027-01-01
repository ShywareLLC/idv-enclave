"use strict";
// The message a tenant device clear carries (the enclave signs it, the
// tenant's RA co-signs it, the community API checks both: core
// embodiments/shyware/api/device_memory.go DeviceClearMessage).
const crypto = require("crypto");

const DEVICE_CLEAR_CONTRACT = "shyware-device-clear-v1";

function deviceClearMessage({ ledger, tenant, key_id, person, expires_at }) {
  return crypto.createHash("sha256").update([DEVICE_CLEAR_CONTRACT, ledger, tenant, key_id, person, String(expires_at)].join("\0")).digest();
}

module.exports = { DEVICE_CLEAR_CONTRACT, deviceClearMessage };
