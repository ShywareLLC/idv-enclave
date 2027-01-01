"use strict";
// The message every device reinstatement carries (the enclave signs it after the
// config's identity check, the config's RA co-signs it, the relay checks both:
// core api/guard devicememory.go DeviceReinstateMessage).
const crypto = require("crypto");

const DEVICE_REINSTATE_CONTRACT = "shyware-device-reinstate-v1";

function deviceReinstateMessage({ ledger, tenant, key_id, person, expires_at }) {
  return crypto.createHash("sha256").update([DEVICE_REINSTATE_CONTRACT, ledger, tenant, key_id, person, String(expires_at)].join("\0")).digest();
}

// One approval for every config: the config's identity check passed for `person`; valid 180 s.
function signDeviceReinstate({ ledger, tenant, key_id, person }, privateKey, now = Date.now()) {
  const approval = { contract: DEVICE_REINSTATE_CONTRACT, ledger, tenant, key_id, person, expires_at: Math.floor(now / 1000) + 180 };
  return { ...approval, sig: crypto.sign(null, deviceReinstateMessage(approval), privateKey).toString("base64") };
}

module.exports = { DEVICE_REINSTATE_CONTRACT, deviceReinstateMessage, signDeviceReinstate };
