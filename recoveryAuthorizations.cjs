const crypto = require('node:crypto');
const digest = (domain, payload) => crypto.createHash('sha256').update(domain + '\0' + payload).digest();
const pq = require('./pqKey.cjs');
// The enclave's identity approval (identity_signature) and the RA's
// co-signature (reconciliation_signature) are each one ML-DSA-65 signature
// over the payload's digest, by the enclave's key and the RA's key.
// The chain-facing voting approval: the same change without the identity hash
// or the account (core domain/state/separated_release.go checks it).
const VOTE_CHAIN_CONTRACT = 'shyvoting-chain-reconcile-v1';
function voteChainBinding(data, oldID) {
  return {contract:VOTE_CHAIN_CONTRACT,scoping_id:data.scoping_id,old_submission_id:oldID,voter_pub_key:data.voter_pub_key,
    new_submission_nonce:data.new_submission_nonce,new_choices:data.new_choices || [],commitment:data.commitment || ''};
}
function createRecoveryApproval(data, oldID, userID, privateKey, now = Math.floor(Date.now()/1000)) {
  const payload = Buffer.from(JSON.stringify({contract:'shyvoting-reconcile-v1',scoping_id:data.scoping_id,identity_hash:data.identity_hash,
    old_submission_id:oldID,voter_pub_key:data.voter_pub_key,new_submission_nonce:data.new_submission_nonce,new_choices:data.new_choices || [],user_id:userID,expires_at:now+180})).toString('base64');
  const chainPayload = Buffer.from(JSON.stringify(voteChainBinding(data, oldID))).toString('base64');
  return {payload,identity_signature:crypto.sign(null,digest('shyvoting-reconcile-identity-v1',payload),privateKey).toString('base64'),
    chain_payload:chainPayload,chain_identity_signature:crypto.sign(null,digest(VOTE_CHAIN_CONTRACT+'-identity',chainPayload),privateKey).toString('base64')};
}
// Returns the chain proof's recovery ({payload, identity_signature, reconciliation_signature}).
function verifyRecoveryApproval(data, approval, identityKey, reconcileKey, now = Math.floor(Date.now()/1000)) {
  if (!approval || !reconcileKey || typeof approval.payload !== 'string' || approval.payload.length > 16384) throw Error('Missing recovery co-authorization');
  const message=JSON.parse(Buffer.from(approval.payload,'base64').toString('utf8'));
  if(message.contract !== 'shyvoting-reconcile-v1' || !Number.isSafeInteger(message.expires_at) || message.expires_at < now || message.expires_at > now+180 ||
    ['scoping_id','identity_hash','old_submission_id','voter_pub_key','new_submission_nonce'].some(field=>message[field] !== data[field]) ||
    JSON.stringify(message.new_choices) !== JSON.stringify(data.new_choices || [])) throw Error('Recovery scope mismatch');
  if(!pq.verify(identityKey,digest('shyvoting-reconcile-identity-v1',approval.payload),approval.identity_signature) ||
    !pq.verify(reconcileKey,digest('shyvoting-reconcile-v1',approval.payload),approval.reconciliation_signature)) throw Error('Invalid recovery co-authorization');
  if (typeof approval.chain_payload !== 'string' || approval.chain_payload.length > 16384) throw Error('Missing recovery co-authorization');
  let chain;
  try { chain=JSON.parse(Buffer.from(approval.chain_payload,'base64').toString('utf8')); } catch { throw Error('Recovery scope mismatch'); }
  if (JSON.stringify(chain) !== JSON.stringify(voteChainBinding(data, data.old_submission_id))) throw Error('Recovery scope mismatch');
  if(!pq.verify(identityKey,digest(VOTE_CHAIN_CONTRACT+'-identity',approval.chain_payload),approval.chain_identity_signature) ||
    !pq.verify(reconcileKey,digest(VOTE_CHAIN_CONTRACT,approval.chain_payload),approval.chain_reconciliation_signature)) throw Error('Invalid recovery co-authorization');
  return {payload:approval.chain_payload,identity_signature:approval.chain_identity_signature,reconciliation_signature:approval.chain_reconciliation_signature};
}
// Every two-list core's recovery (store, chat, cam): the same two signatures
// over its own contract, so a voting approval never passes as a two-list one
// or the reverse. It binds the core, the scope, the identity, the entry it
// replaces or withdraws, the new device key, the op, the new nonce and the new
// payload (sha256 of payload_json; "" for a withdrawal).
const TWO_LIST_FIELDS = ['core','scoping_id','identity_hash','old_submission_id','device_pub_key','op','submission_nonce','payload_hash'];
const payloadHashOf = (data, op) => op === 'withdraw' ? '' : crypto.createHash('sha256').update(String(data.payload_json ?? '')).digest('hex');
function twoListBinding(core, op, data) {
  return {core,scoping_id:data.scoping_id,identity_hash:data.identity_hash,old_submission_id:data.old_submission_id,device_pub_key:data.device_pub_key,
    op,submission_nonce:data.submission_nonce,payload_hash:payloadHashOf(data, op)};
}
// The chain-facing approval: the same change without the identity hash (which
// must never reach the ledger next to an entry), signed by this enclave and
// co-signed by the RA; the chain checks both (core protocol/submission/proofs.go).
const CHAIN_CONTRACT = 'shyware-two-list-chain-reconcile-v1';
function chainBinding(core, op, data) {
  const { identity_hash, ...rest } = twoListBinding(core, op, data);
  return { contract: CHAIN_CONTRACT, ...rest };
}
function createTwoListRecoveryApproval(core, op, data, privateKey, now = Math.floor(Date.now()/1000)) {
  const payload = Buffer.from(JSON.stringify({contract:'shyware-two-list-reconcile-v1',...twoListBinding(core, op, data),expires_at:now+180})).toString('base64');
  const chainPayload = Buffer.from(JSON.stringify(chainBinding(core, op, data))).toString('base64');
  return {payload,identity_signature:crypto.sign(null,digest('shyware-two-list-reconcile-identity-v1',payload),privateKey).toString('base64'),
    chain_payload:chainPayload,chain_identity_signature:crypto.sign(null,digest(CHAIN_CONTRACT+'-identity',chainPayload),privateKey).toString('base64')};
}
// Returns the chain proof's recovery ({payload, identity_signature, reconciliation_signature}).
function verifyTwoListRecoveryApproval(core, op, data, approval, identityKey, reconcileKey, now = Math.floor(Date.now()/1000)) {
  if (!approval || !reconcileKey || typeof approval.payload !== 'string' || approval.payload.length > 16384) throw Error('Missing recovery co-authorization');
  let message;
  try { message=JSON.parse(Buffer.from(approval.payload,'base64').toString('utf8')); } catch { throw Error('Recovery scope mismatch'); }
  const want = twoListBinding(core, op, data);
  if(message?.contract !== 'shyware-two-list-reconcile-v1' || !Number.isSafeInteger(message.expires_at) || message.expires_at < now || message.expires_at > now+180 ||
    TWO_LIST_FIELDS.some(field=>message[field] !== want[field])) throw Error('Recovery scope mismatch');
  if(!pq.verify(identityKey,digest('shyware-two-list-reconcile-identity-v1',approval.payload),approval.identity_signature) ||
    !pq.verify(reconcileKey,digest('shyware-two-list-reconcile-v1',approval.payload),approval.reconciliation_signature)) throw Error('Invalid recovery co-authorization');
  if (typeof approval.chain_payload !== 'string' || approval.chain_payload.length > 16384) throw Error('Missing recovery co-authorization');
  let chain;
  try { chain=JSON.parse(Buffer.from(approval.chain_payload,'base64').toString('utf8')); } catch { throw Error('Recovery scope mismatch'); }
  const chainWant = chainBinding(core, op, data);
  if (Object.keys(chain).length !== Object.keys(chainWant).length || Object.keys(chainWant).some(f=>chain[f] !== chainWant[f])) throw Error('Recovery scope mismatch');
  if(!pq.verify(identityKey,digest(CHAIN_CONTRACT+'-identity',approval.chain_payload),approval.chain_identity_signature) ||
    !pq.verify(reconcileKey,digest(CHAIN_CONTRACT,approval.chain_payload),approval.chain_reconciliation_signature)) throw Error('Invalid recovery co-authorization');
  return {payload:approval.chain_payload,identity_signature:approval.chain_identity_signature,reconciliation_signature:approval.chain_reconciliation_signature};
}
// Wire notes (notesPublication.cjs; core domain/state/shynotes "recover"): a
// holder who lost the spend secret moves their notes to a new address. The
// enclave's approval binds the receive identity, the inputs, the nonce, the
// beacon and the outputs hash; the RA co-signs it only for inputs in that
// identity's linkage. The chain-facing payload is the same transfer without
// the tenant and the identity, in core RecoverPayload's field order.
const NOTES_CONTRACT = 'shynotes-reconcile-v1';
const NOTES_CHAIN_CONTRACT = 'shynotes-chain-recover-v1';
const notesBinding = (tenant, data) => ({tenant,scoping_id:data.scoping_id,identity_hash:data.identity_hash,inputs:data.inputs,
  submission_nonce:data.submission_nonce,beacon_block_hash:data.beacon_block_hash,outputs_hash:data.outputs_hash});
const notesChainBinding = data => ({contract:NOTES_CHAIN_CONTRACT,scoping_id:data.scoping_id,submission_nonce:data.submission_nonce,
  beacon_block_hash:data.beacon_block_hash,inputs:data.inputs,outputs_hash:data.outputs_hash});
function createNotesRecoveryApproval(tenant, data, privateKey, now = Math.floor(Date.now()/1000)) {
  const payload = Buffer.from(JSON.stringify({contract:NOTES_CONTRACT,...notesBinding(tenant, data),expires_at:now+180})).toString('base64');
  const chainPayload = Buffer.from(JSON.stringify(notesChainBinding(data))).toString('base64');
  return {payload,identity_signature:crypto.sign(null,digest(NOTES_CONTRACT+'-identity',payload),privateKey).toString('base64'),
    chain_payload:chainPayload,chain_identity_signature:crypto.sign(null,digest(NOTES_CHAIN_CONTRACT+'-identity',chainPayload),privateKey).toString('base64')};
}
// data: {scoping_id, inputs, submission_nonce, beacon_block_hash, outputs_hash}.
// Returns {identity_hash, recovery} (recovery: the chain transfer's approval).
function verifyNotesRecoveryApproval(tenant, data, approval, identityKey, reconcileKey, now = Math.floor(Date.now()/1000)) {
  if (!approval || !reconcileKey || typeof approval.payload !== 'string' || approval.payload.length > 16384 ||
    typeof approval.chain_payload !== 'string' || approval.chain_payload.length > 16384) throw Error('Missing recovery co-authorization');
  let message, chain;
  try { message=JSON.parse(Buffer.from(approval.payload,'base64').toString('utf8')); chain=JSON.parse(Buffer.from(approval.chain_payload,'base64').toString('utf8')); }
  catch { throw Error('Recovery scope mismatch'); }
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const want = notesBinding(tenant, {...data, identity_hash: message?.identity_hash});
  if (message?.contract !== NOTES_CONTRACT || !/^[0-9a-f]{64}$/.test(String(message.identity_hash)) || !Number.isSafeInteger(message.expires_at) ||
    message.expires_at < now || message.expires_at > now+180 || Object.keys(want).some(f=>!same(message[f], want[f]))) throw Error('Recovery scope mismatch');
  if (!same(chain, notesChainBinding(data))) throw Error('Recovery scope mismatch');
  if(!pq.verify(identityKey,digest(NOTES_CONTRACT+'-identity',approval.payload),approval.identity_signature) ||
    !pq.verify(reconcileKey,digest(NOTES_CONTRACT,approval.payload),approval.reconciliation_signature) ||
    !pq.verify(identityKey,digest(NOTES_CHAIN_CONTRACT+'-identity',approval.chain_payload),approval.chain_identity_signature) ||
    !pq.verify(reconcileKey,digest(NOTES_CHAIN_CONTRACT,approval.chain_payload),approval.chain_reconciliation_signature)) throw Error('Invalid recovery co-authorization');
  return {identity_hash:message.identity_hash,
    recovery:{payload:approval.chain_payload,identity_signature:approval.chain_identity_signature,reconciliation_signature:approval.chain_reconciliation_signature}};
}
function approvedBiometricDecision(decision) {
  const live=decision.liveness || decision.liveness_checks;
  const face=decision.face_match || decision.face_matches;
  const approved=entry=>Array.isArray(entry)?entry.length>0 && entry.every(x=>x.status==='Approved'):entry && entry.status==='Approved';
  return decision.status==='Approved' && approved(live) && approved(face);
}
module.exports={createRecoveryApproval,verifyRecoveryApproval,createTwoListRecoveryApproval,verifyTwoListRecoveryApproval,createNotesRecoveryApproval,verifyNotesRecoveryApproval,approvedBiometricDecision};
