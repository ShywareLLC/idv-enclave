const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {createRecoveryApproval,verifyRecoveryApproval,approvedBiometricDecision}=require('./recoveryAuthorizations.cjs');
const {buildSeparatedRelease,deviceSigMessage}=require('./separatedPublication.cjs');
const hash=value=>crypto.createHash('sha256').update(value).digest('hex');
const identity=crypto.generateKeyPairSync('ml-dsa-65'),reconcile=crypto.generateKeyPairSync('ml-dsa-65');
const original=crypto.generateKeyPairSync('ml-dsa-65'),replacement=crypto.generateKeyPairSync('ml-dsa-65');
const pub=key=>require('./pqKey.cjs').rawPublicHex(key.publicKey);
const poll={poll_id:'poll',options:['yes','no'],voting_method:'plurality',status:'open',start_time:0,end_time:9999};
const voterID='b'.repeat(64),beacon='c'.repeat(64),originalOwner=hash('partition-migration-auth:'+pub(original)+':poll');
function state(ballots){const records=JSON.stringify({contract:'shyvoting-inspection-v1',poll,votes:ballots,voters:[{identity_hash:voterID}]});return{records,records_root:hash('shyvoting-state-v2:poll:poll\0'+records)}}
function update(key,old,nonce,choices){const p=pub(key);return{type:6,data:{scoping_id:'poll',identity_hash:voterID,old_submission_id:old,new_submission_nonce:nonce,new_choices:choices,beacon_block_hash:beacon,beacon_block_height:1,voter_pub_key:p,voter_sig:crypto.sign(null,Buffer.from(deviceSigMessage(6,nonce,'poll',choices)),key.privateKey).toString('base64'),idv_attestation_sig:crypto.sign(null,crypto.createHash('sha256').update(p+'poll'+voterID).digest(),identity.privateKey).toString('base64')}}}
function approval(data){const a=createRecoveryApproval(data,data.old_submission_id,'user',identity.privateKey,100);a.reconciliation_signature=crypto.sign(null,crypto.createHash('sha256').update('shyvoting-reconcile-v1\0'+a.payload).digest(),reconcile.privateKey).toString('base64');a.chain_reconciliation_signature=crypto.sign(null,crypto.createHash('sha256').update('shyvoting-chain-reconcile-v1\0'+a.chain_payload).digest(),reconcile.privateKey).toString('base64');return a}
test('keyless recovery moves the ballot to the new key, without duplicating participation; the chain gets an approval that names no identity',()=>{
 const first=state([{ballot_id:'old',choices:['yes'],voter_pub_key_hash:originalOwner}]);
 const fresh=update(replacement,'old','a'.repeat(64),['no']);
 assert.throws(()=>buildSeparatedRelease(first,[fresh],identity.publicKey,{'1':beacon},100),/own/);
 fresh.data.recovery_authorization=approval(fresh.data);
 const next=buildSeparatedRelease(first,[fresh],identity.publicKey,{'1':beacon},100,reconcile.publicKey);
 const newOwner=hash('partition-migration-auth:'+pub(replacement)+':poll');
 assert.equal(next.ballots.length,1);assert.equal(next.participants.length,1);assert.equal(next.ballots[0].voter_pub_key_hash,newOwner);
 const rc=next.changes[0];
 assert.equal(rc.type,6);assert.ok(rc.recovery);
 const chainApproval=Buffer.from(rc.recovery.payload,'base64').toString();
 assert.ok(!chainApproval.includes(voterID)&&!chainApproval.includes('user'),'the chain approval names no identity or account');
 // The lost key owns nothing any more; the new key changes and withdraws on its own.
 const fromOriginal=update(original,next.ballots[0].ballot_id,'d'.repeat(64),['yes']);
 assert.throws(()=>buildSeparatedRelease(state(next.ballots),[fromOriginal],identity.publicKey,{'1':beacon},100),/own/);
 const fromNew=update(replacement,next.ballots[0].ballot_id,'e'.repeat(64),[]);
 const last=buildSeparatedRelease(state(next.ballots),[fromNew],identity.publicKey,{'1':beacon},100,reconcile.publicKey);
 assert.equal(last.ballots.length,0);assert.equal(last.participants.length,0);
 assert.equal(JSON.stringify(next).includes('recovery_authorization'),false);
 const noChain=approval(fresh.data);delete noChain.chain_reconciliation_signature;
 assert.throws(()=>buildSeparatedRelease(first,[{...fresh,data:{...fresh.data,recovery_authorization:noChain}}],identity.publicKey,{'1':beacon},100,reconcile.publicKey),/co-authorization/);
});
test('recovery rejects missing co-signature, expired proof and altered action scope',()=>{
 const data=update(replacement,'old','a'.repeat(64),['no']).data;const a=approval(data);
 assert.doesNotThrow(()=>verifyRecoveryApproval(data,a,identity.publicKey,reconcile.publicKey,100));
 assert.throws(()=>verifyRecoveryApproval(data,{...a,reconciliation_signature:''},identity.publicKey,reconcile.publicKey,100),/co-authorization/);
 assert.throws(()=>verifyRecoveryApproval(data,a,identity.publicKey,reconcile.publicKey,281),/scope/);
 assert.throws(()=>verifyRecoveryApproval({...data,new_choices:[]},a,identity.publicKey,reconcile.publicKey,100),/scope/);
 assert.throws(()=>verifyRecoveryApproval({...data,identity_hash:'f'.repeat(64)},a,identity.publicKey,reconcile.publicKey,100),/scope/);
});
test('biometric recovery requires explicit liveness and face-match approval',()=>{
 assert.equal(Boolean(approvedBiometricDecision({status:'Approved'})),false);
 assert.equal(Boolean(approvedBiometricDecision({status:'Approved',liveness_checks:[],face_matches:[]})),false);
 assert.equal(Boolean(approvedBiometricDecision({status:'Approved',liveness:{status:'Approved'},face_match:{status:'Approved'}})),true);
 assert.equal(Boolean(approvedBiometricDecision({status:'Approved',liveness_checks:[{status:'Approved'}],face_matches:[{status:'Declined'}]})),false);
});

// Both approvals are one ML-DSA-65 signature each: the enclave's identity
// approval and the RA's co-signature, neither accepted under the other's key.
test('the recovery approvals are ML-DSA-65 signatures by the two keys', () => {
  const data = { scoping_id: 'p', identity_hash: 'a'.repeat(64), old_submission_id: 'b'.repeat(64), voter_pub_key: pub(original), new_submission_nonce: 'd'.repeat(64), new_choices: ['yes'] };
  const a = createRecoveryApproval(data, data.old_submission_id, '', identity.privateKey, 100);
  assert.equal(a.identity_signature_pq, undefined);
  const d = crypto.createHash('sha256').update('shyvoting-reconcile-v1\0' + a.payload).digest();
  const approved = { ...a, reconciliation_signature: crypto.sign(null, d, reconcile.privateKey).toString('base64'), chain_reconciliation_signature: crypto.sign(null,crypto.createHash('sha256').update('shyvoting-chain-reconcile-v1\0'+a.chain_payload).digest(),reconcile.privateKey).toString('base64') };
  assert.doesNotThrow(() => verifyRecoveryApproval(data, approved, identity.publicKey, reconcile.publicKey, 100));
  assert.throws(() => verifyRecoveryApproval(data, approved, reconcile.publicKey, identity.publicKey, 100), /co-authorization/);
  const byEnclave = { ...a, reconciliation_signature: crypto.sign(null, d, identity.privateKey).toString('base64') };
  assert.throws(() => verifyRecoveryApproval(data, byEnclave, identity.publicKey, reconcile.publicKey, 100), /co-authorization/);
});
test('sealed poll: a recovered ballot passes to the approved new key, which alone can reveal it while paused',()=>{
 const {sealedCommitment,sealedSigMessage,revealSigMessage}=require('./separatedPublication.cjs');
 const sealedPoll={...poll,sealed:true};
 const snap=(ballots,p=sealedPoll)=>{const records=JSON.stringify({contract:'shyvoting-inspection-v1',poll:p,votes:ballots,voters:[{identity_hash:voterID}]});return{records,records_root:hash('shyvoting-state-v2:poll:poll\0'+records)}};
 const oldCommit=sealedCommitment('poll',['yes'],'1'.repeat(64));
 const before=[{ballot_id:'0'.repeat(64),choices:[],voter_pub_key_hash:originalOwner,commitment:oldCommit}];
 // The device lost the original key: it recommits under a new one, with the enclave's approval and the RA's co-signature.
 const salt='2'.repeat(64),commitment=sealedCommitment('poll',['no'],salt),nonce='a'.repeat(64),p=pub(replacement);
 const change={type:6,data:{scoping_id:'poll',identity_hash:voterID,old_submission_id:'0'.repeat(64),new_submission_nonce:nonce,new_choices:[],commitment,
  beacon_block_hash:beacon,beacon_block_height:1,voter_pub_key:p,
  voter_sig:crypto.sign(null,Buffer.from(sealedSigMessage(6,nonce,'poll',commitment)),replacement.privateKey).toString('base64'),
  idv_attestation_sig:crypto.sign(null,crypto.createHash('sha256').update(p+'poll'+voterID).digest(),identity.privateKey).toString('base64')}};
 assert.throws(()=>buildSeparatedRelease(snap(before),[change],identity.publicKey,{'1':beacon},100),/own/);
 change.data.recovery_authorization=approval(change.data);
 const next=buildSeparatedRelease(snap(before),[change],identity.publicKey,{'1':beacon},100,reconcile.publicKey);
 const newOwner=hash('partition-migration-auth:'+p+':poll');
 assert.equal(next.ballots.length,1);assert.equal(next.ballots[0].voter_pub_key_hash,newOwner);assert.equal(next.ballots[0].commitment,commitment);
 assert.equal(next.new_enrollments,0);
 // A retry of the same envelope is idempotent.
 assert.deepEqual(buildSeparatedRelease(snap(next.ballots),[change],identity.publicKey,{'1':beacon},100,reconcile.publicKey).ballots,next.ballots);
 // Paused: the new key reveals; the lost key could not.
 const id=next.ballots[0].ballot_id,paused=snap(next.ballots,{...sealedPoll,status:'closed'});
 const reveal=(key,choices,s)=>({type:8,data:{scoping_id:'poll',old_submission_id:id,choices,salt:s,voter_pub_key:pub(key),submission_nonce:'e'.repeat(64),beacon_block_hash:beacon,beacon_block_height:1,
  voter_sig:crypto.sign(null,Buffer.from(revealSigMessage(id,'poll',choices,s)),key.privateKey).toString('base64')}});
 assert.throws(()=>buildSeparatedRelease(paused,[reveal(original,['no'],salt)],identity.publicKey,{'1':beacon},100),/own/);
 const opened=buildSeparatedRelease(paused,[reveal(replacement,['no'],salt)],identity.publicKey,{'1':beacon},100);
 assert.deepEqual(opened.ballots[0].choices,['no']);
 // An unsealed poll's recovered ballot passes to the new key too (the chain checks one owner key).
 const plain=update(replacement,'old','b'.repeat(64),['no']);plain.data.recovery_authorization=approval(plain.data);
 const moved=buildSeparatedRelease(state([{ballot_id:'old',choices:['yes'],voter_pub_key_hash:originalOwner}]),[plain],identity.publicKey,{'1':beacon},100,reconcile.publicKey);
 assert.equal(moved.ballots[0].voter_pub_key_hash,hash('partition-migration-auth:'+pub(replacement)+':poll'));
});
