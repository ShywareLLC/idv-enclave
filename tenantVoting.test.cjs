// Tenant polls on a shared ledger: full-scope enrollments, weighted ballots,
// grants from the tenant's authority, and recovery after an erase.
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {createRecoveryApproval}=require('./recoveryAuthorizations.cjs');
const {buildSeparatedRelease,deviceSigMessage,enrollmentMessage}=require('./separatedPublication.cjs');
const {signGrant,grantFor}=require('./tenantGrants.cjs');
const hash=v=>crypto.createHash('sha256').update(v).digest('hex');
const pub=k=>require('./pqKey.cjs').rawPublicHex(k.publicKey);
const enclave=crypto.generateKeyPairSync('ml-dsa-65'),ra=crypto.generateKeyPairSync('ml-dsa-65'),authority=crypto.generateKeyPairSync('ml-dsa-65');
const first=crypto.generateKeyPairSync('ml-dsa-65'),second=crypto.generateKeyPairSync('ml-dsa-65');
const voter='b'.repeat(64),beacon='c'.repeat(64),scope='bigglom/voting/p1';
const poll=(weighted)=>({poll_id:'p1',options:['yes','no'],voting_method:'plurality',status:'open',start_time:0,end_time:9999,...(weighted?{weighted:true}:{})});
function state(p,votes,voters){const records=JSON.stringify({contract:'shyvoting-inspection-v1',poll:p,votes,voters});return{records,records_root:hash('shyvoting-state-v2:poll:p1\0'+records)}}
function envelope(type,key,nonce,choices,{signScope=scope,weight,signedWeight=weight,old}={}){
 const p=pub(key);
 const data={scoping_id:'p1',identity_hash:voter,beacon_block_hash:beacon,beacon_block_height:1,voter_pub_key:p,
  voter_sig:crypto.sign(null,Buffer.from(deviceSigMessage(type,nonce,'p1',choices)),key.privateKey).toString('base64'),
  idv_attestation_sig:crypto.sign(null,enrollmentMessage(p,signScope,voter,signedWeight),enclave.privateKey).toString('hex'),
  ...(weight===undefined?{}:{weight})};
 if(type===2)Object.assign(data,{submission_nonce:nonce,choices});else Object.assign(data,{old_submission_id:old,new_submission_nonce:nonce,new_choices:choices});
 return{type,data};
}
const build=(snap,subs,raKey=null)=>buildSeparatedRelease(snap,subs,enclave.publicKey,{'1':beacon},100,raKey,[],{enrollmentScope:scope});

test('a tenant poll accepts only enrollments for its full scope',()=>{
 const snap=state(poll(false),[],[]);
 assert.equal(build(snap,[envelope(2,first,'a'.repeat(64),['yes'])]).ballots.length,1);
 assert.throws(()=>build(snap,[envelope(2,first,'a'.repeat(64),['yes'],{signScope:'p1'})]),/enrollment authority/);
 assert.throws(()=>build(snap,[envelope(2,first,'a'.repeat(64),['yes'],{signScope:'other/voting/p1'})]),/enrollment authority/);
 // Thumbprint's relay passes no options: the bare poll id, as before.
 assert.equal(buildSeparatedRelease(snap,[envelope(2,first,'a'.repeat(64),['yes'],{signScope:'p1'})],enclave.publicKey,{'1':beacon},100).ballots.length,1);
});

test('weighted ballots carry the weight bound in their enrollment',()=>{
 const snap=state(poll(true),[],[]);
 const out=build(snap,[envelope(2,first,'a'.repeat(64),['yes'],{weight:3})]);
 assert.equal(out.ballots[0].weight,3);
 assert.deepEqual(Object.keys(out.participants[0]),['identity_hash']);
 assert.throws(()=>build(snap,[envelope(2,first,'a'.repeat(64),['yes'],{weight:5,signedWeight:3})]),/enrollment authority/);
 assert.throws(()=>build(snap,[envelope(2,first,'a'.repeat(64),['yes'])]),/weight/);
 assert.throws(()=>build(snap,[envelope(2,first,'a'.repeat(64),['yes'],{weight:0})]),/weight/);
 assert.throws(()=>build(state(poll(false),[],[]),[envelope(2,first,'a'.repeat(64),['yes'],{weight:2})]),/weight/);
 assert.equal(JSON.stringify(build(state(poll(false),[],[]),[envelope(2,first,'a'.repeat(64),['yes'])])).includes('weight'),false);
});

test('a weight change with the same choices is an update, not a no-op',()=>{
 const cast=build(state(poll(true),[],[]),[envelope(2,first,'a'.repeat(64),['yes'],{weight:3})]);
 const b=cast.ballots[0];
 const resend=build(state(poll(true),cast.ballots,cast.participants),[envelope(6,first,'a'.repeat(64),['yes'],{weight:4,old:b.ballot_id})]);
 assert.equal(resend.ballots.length,1);assert.equal(resend.ballots[0].weight,4);
});

test('after an erase, a new key updates the old ballot only with both recovery approvals',()=>{
 const cast=build(state(poll(false),[],[]),[envelope(2,first,'a'.repeat(64),['yes'])]);
 const old=cast.ballots[0];
 const snap=state(poll(false),cast.ballots,cast.participants);
 const change=envelope(6,second,'d'.repeat(64),['no'],{old:old.ballot_id});
 assert.throws(()=>build(snap,[change],ra.publicKey),/own/);
 const a=createRecoveryApproval(change.data,old.ballot_id,'',enclave.privateKey,100);
 change.data.recovery_authorization={...a};
 assert.throws(()=>build(snap,[change],ra.publicKey),/co-authorization/);
 change.data.recovery_authorization.reconciliation_signature=crypto.sign(null,crypto.createHash('sha256').update('shyvoting-reconcile-v1\0'+a.payload).digest(),ra.privateKey).toString('base64');
 change.data.recovery_authorization.chain_reconciliation_signature=crypto.sign(null,crypto.createHash('sha256').update('shyvoting-chain-reconcile-v1\0'+a.chain_payload).digest(),ra.privateKey).toString('base64');
 const out=build(snap,[change],ra.publicKey);
 assert.equal(out.ballots.length,1);assert.equal(out.participants.length,1);
 assert.deepEqual(out.ballots[0].choices,['no']);
 assert.notEqual(out.ballots[0].voter_pub_key_hash,old.voter_pub_key_hash,'the recovered ballot passes to the new key');
 // The tenant authority can't stand in for the reconciling authority.
 const forged=envelope(6,second,'e'.repeat(64),['no'],{old:old.ballot_id});
 const b=createRecoveryApproval(forged.data,old.ballot_id,'',enclave.privateKey,100);
 forged.data.recovery_authorization={...b,reconciliation_signature:crypto.sign(null,crypto.createHash('sha256').update('shyvoting-reconcile-v1\0'+b.payload).digest(),authority.privateKey).toString('base64'),chain_reconciliation_signature:crypto.sign(null,crypto.createHash('sha256').update('shyvoting-chain-reconcile-v1\0'+b.chain_payload).digest(),authority.privateKey).toString('base64')};
 assert.throws(()=>build(snap,[forged],ra.publicKey),/co-authorization/);
});

test('grants: signed by the tenant authority, for this scope, recent, with a weight on weighted polls',()=>{
 const holder='f'.repeat(64),now=1000;
 const g=signGrant({tenant:'bigglom',org:'o1',holder_ref:holder,role:'member',weight:2,scope,exp:now+300},authority.privateKey);
 const opts={tenant:'bigglom',scope,authorityKeys:[pub(authority)],weighted:true,now};
 assert.equal(grantFor(g,opts).weight,2);
 assert.throws(()=>grantFor(g,{...opts,authorityKeys:[pub(ra)]}),/authority/);
 assert.throws(()=>grantFor(g,{...opts,scope:'bigglom/voting/p2'}),/scope/);
 assert.throws(()=>grantFor(g,{...opts,tenant:'other'}),/scope/);
 assert.throws(()=>grantFor(g,{...opts,now:now+301}),/expired/);
 assert.throws(()=>grantFor({...g,payload:{...g.payload,weight:9}},opts),/signature/);
 assert.throws(()=>grantFor(g,{...opts,weighted:false}),/weighted/);
 assert.throws(()=>grantFor(undefined,opts),/grant/);
 const long=signGrant({tenant:'bigglom',org:'o1',holder_ref:holder,role:'member',scope,exp:now+3600},authority.privateKey);
 assert.throws(()=>grantFor(long,{...opts,weighted:false}),/expired/);
});
