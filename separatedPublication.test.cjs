const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { buildSeparatedRelease, signSeparatedRelease, deviceSigMessage } = require('./separatedPublication.cjs');
const authority = crypto.generateKeyPairSync('ml-dsa-65');
const device = crypto.generateKeyPairSync('ml-dsa-65');
const voter = require('./pqKey.cjs').rawPublicHex(device.publicKey);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const identity = 'b'.repeat(64), beacon = 'c'.repeat(64);
const poll = {poll_id:'poll',options:['yes','no'],voting_method:'plurality',status:'open',start_time:0,end_time:9999999999};
function snapshot(votes=[],voters=[]) {
 const records=JSON.stringify({contract:'shyvoting-inspection-v1',poll,votes,voters});
 return {records,records_root:hash('shyvoting-state-v2:poll:poll\0'+records)};
}
function input(type,choices,nonce='a'.repeat(64),old) {
 const data={scoping_id:'poll',voter_pub_key:voter,identity_hash:identity,beacon_block_hash:beacon,beacon_block_height:1,
  idv_attestation_sig:crypto.sign(null,crypto.createHash('sha256').update(voter+'poll'+identity).digest(),authority.privateKey).toString('base64')};
 if(type===2)Object.assign(data,{submission_nonce:nonce,choices});
 else Object.assign(data,{new_submission_nonce:nonce,new_choices:choices,old_submission_id:old});
 data.voter_sig=crypto.sign(null,Buffer.from(deviceSigMessage(type,nonce,'poll',choices)),device.privateKey).toString('base64');
 return {type,data};
}
const build=(state,inputs)=>buildSeparatedRelease(state,inputs,authority.publicKey,{'1':beacon},100);

test('admission diagnostics expose only fixed predicate codes',()=>{
 const {admissionFailureCode}=require('./separatedPublication.cjs');
 assert.equal(admissionFailureCode(new Error('Update does not own an active ballot')),'update_owner_mismatch');
 assert.equal(admissionFailureCode(new Error('Invalid nonce or stale ledger beacon')),'invalid_or_expired_beacon');
 assert.equal(admissionFailureCode(new Error('private voter payload')),'admission_rejected');
 assert.equal(admissionFailureCode(new Error('toString')),'admission_rejected');
});

test('cast, replace, withdraw and retry preserve independent lists',()=>{
 const cast=input(2,['yes']);const first=build(snapshot(),[cast]);
 assert.equal(first.ballots.length,1);assert.equal(first.participants.length,1);
 const state=snapshot(first.ballots,first.participants);
 assert.equal(build(state,[cast]).new_enrollments,0);
 const next=build(state,[input(6,['no'],'d'.repeat(64),first.ballots[0].ballot_id)]);
 assert.deepEqual(next.ballots[0].choices,['no']);assert.equal(next.participants[0].identity_hash,identity);
 const last=build(snapshot(next.ballots,next.participants),[input(6,[],'e'.repeat(64),next.ballots[0].ballot_id)]);
 assert.deepEqual(last.ballots,[]);assert.deepEqual(last.participants,[]);
 const wire=signSeparatedRelease(first,authority.privateKey);
 assert.equal(crypto.verify(null,crypto.createHash('sha256').update('shyvoting-separated-release-v1\0').update(JSON.stringify(wire.data)).digest(),authority.publicKey,Buffer.from(wire.signature,'base64')),true);
 const serialized=JSON.stringify(wire);
 for(const field of ['submission_nonce','idv_attestation_sig','didit_session_id','old_submission_id','identity_hash":"'+identity])assert.equal(JSON.stringify({...wire.data,participants:[]}).includes(field),false,field);
 // The lists carry no device key, signature or nonce; the changes carry the
 // device's own proof for the chain and no identity.
 const lists=JSON.stringify({ballots:wire.data.ballots,participants:wire.data.participants});
 for(const field of ['voter_pub_key"','voter_sig','nonce'])assert.equal(lists.includes(field),false,field);
 assert.ok(wire.data.changes.every(c=>c.voter_pub_key&&c.voter_sig)&&!JSON.stringify(wire.data.changes).includes(identity),'changes: device proof, no identity');
 assert.ok(serialized.length>0);
});

test('gate rejects forged authorization, stale entropy, wrong ownership and invalid choices',()=>{
 const altered=input(2,['yes']);altered.data.voter_sig=Buffer.alloc(64).toString('base64');
 assert.throws(()=>build(snapshot(),[altered]),/device signature/);
 const stale=input(2,['yes']);stale.data.beacon_block_height=2;assert.throws(()=>build(snapshot(),[stale]),/beacon/);
 assert.throws(()=>build(snapshot(),[input(2,['invalid'])]),/choices/);
 const first=build(snapshot(),[input(2,['yes'])]);first.ballots[0].voter_pub_key_hash='f'.repeat(64);
 assert.throws(()=>build(snapshot(first.ballots,first.participants),[input(6,['no'],'d'.repeat(64),first.ballots[0].ballot_id)]),/own/);
});

test('stale supplemental authorization cannot override canonical device ownership',()=>{
 const first=build(snapshot(),[input(2,['yes'])]);
 const state=snapshot(first.ballots,first.participants);
 const stale=[{identity_hash:identity,voter_pub_key:voter,owner_hash:'f'.repeat(64)}];
 const update=input(6,['no'],'d'.repeat(64),first.ballots[0].ballot_id);
 const release=buildSeparatedRelease(state,[update],authority.publicKey,{'1':beacon},100,null,stale);
 assert.deepEqual(release.ballots[0].choices,['no']);
 assert.equal(release.ballots[0].voter_pub_key_hash,first.ballots[0].voter_pub_key_hash);
 assert.deepEqual(release.participants,first.participants);
 const retried=buildSeparatedRelease(snapshot(release.ballots,release.participants),[update],authority.publicKey,{'1':beacon},100,null,stale);
 assert.deepEqual(retried.ballots,release.ballots);
 const withdrawn=buildSeparatedRelease(state,[input(6,[],'e'.repeat(64),first.ballots[0].ballot_id)],authority.publicKey,{'1':beacon},100,null,stale);
 assert.deepEqual(withdrawn.ballots,[]);
 assert.deepEqual(withdrawn.participants,[]);
 const wrong=JSON.parse(JSON.stringify(first.ballots));wrong[0].voter_pub_key_hash='1'.repeat(64);
 assert.throws(()=>buildSeparatedRelease(snapshot(wrong,first.participants),[update],authority.publicKey,{'1':beacon},100,null,stale),/own/);
});

test('mixed cast/change/withdraw batch is atomic, retryable and reports the failing index',()=>{
 const other=crypto.generateKeyPairSync('ml-dsa-65');
 const otherPub=require('./pqKey.cjs').rawPublicHex(other.publicKey);
 const otherIdentity='1'.repeat(64);
 function otherInput(type,choices,nonce,old){
  const envelope=input(type,choices,nonce,old),data=envelope.data;
  data.voter_pub_key=otherPub;data.identity_hash=otherIdentity;
  data.idv_attestation_sig=crypto.sign(null,crypto.createHash('sha256').update(otherPub+'poll'+otherIdentity).digest(),authority.privateKey).toString('base64');
  data.voter_sig=crypto.sign(null,Buffer.from(deviceSigMessage(type,nonce,'poll',choices)),other.privateKey).toString('base64');
  return envelope;
 }
 const first=build(snapshot(),[input(2,['yes'])]);
 const replace=input(6,['no'],'d'.repeat(64),first.ballots[0].ballot_id);
 const castOther=otherInput(2,['yes'],'2'.repeat(64));
 const mixed=build(snapshot(first.ballots,first.participants),[replace,castOther]);
 assert.equal(mixed.ballots.length,2);assert.equal(mixed.participants.length,2);
 const retried=build(snapshot(mixed.ballots,mixed.participants),[replace,castOther]);
 assert.deepEqual(retried.ballots,mixed.ballots);assert.equal(retried.new_enrollments,0);
 const otherBallot=hash(Buffer.concat([Buffer.from(beacon,'hex'),Buffer.from('2'.repeat(64),'hex')]));
 const withdraw=otherInput(6,[],'3'.repeat(64),otherBallot);
 const last=build(snapshot(mixed.ballots,mixed.participants),[withdraw]);
 assert.equal(last.ballots.length,1);assert.equal(last.participants.length,1);
 assert.deepEqual(build(snapshot(last.ballots,last.participants),[withdraw]).ballots,last.ballots);
 const invalid=otherInput(2,['bad'],'4'.repeat(64));
 assert.throws(()=>build(snapshot(first.ballots,first.participants),[replace,invalid]),error=>error.submissionIndex===1);
 assert.deepEqual(first.ballots[0].choices,['yes']);
});

test('device signatures cover the choices in the same encoding as core ballotrules', () => {
 assert.equal(deviceSigMessage(2, 'n1', 'poll', ['yes']), 'n1:poll:1|3:yes');
 assert.equal(deviceSigMessage(6, 'n2', 'poll', []), 'update:n2:poll:0');
 assert.equal(deviceSigMessage(6, 'n2', 'poll', ['a|b', 'été']), 'update:n2:poll:2|3:a|b|5:été');
});

test('voter keys are ML-DSA-65 only: a forged or Ed25519 signature, or an Ed25519 key, is refused',()=>{
 const stranger=crypto.generateKeyPairSync('ml-dsa-65').privateKey;
 const forged=input(2,['yes']);forged.data.voter_sig=crypto.sign(null,Buffer.from(deviceSigMessage(2,forged.data.submission_nonce,'poll',['yes'])),stranger).toString('base64');
 assert.throws(()=>build(snapshot(),[forged]),/voter device signature/);
 const unbound=input(2,['yes']);unbound.data.idv_attestation_sig=crypto.sign(null,Buffer.alloc(32),authority.privateKey).toString('base64');
 assert.throws(()=>build(snapshot(),[unbound]),/enrollment authority signature/);
 const ed=crypto.generateKeyPairSync('ed25519');
 const classical=input(2,['yes']);classical.data.voter_pub_key=ed.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('hex');
 assert.throws(()=>build(snapshot(),[classical]),/Invalid enrollment identity or device key/);
 const edSig=input(2,['yes']);edSig.data.voter_sig=crypto.sign(null,Buffer.from('x'),ed.privateKey).toString('base64');
 assert.throws(()=>build(snapshot(),[edSig]),/voter device signature/);
});

test('an open-ended poll (end_time 0) stays open until it is closed',()=>{
 const saved=poll.end_time;
 try{
  poll.end_time=0;
  assert.equal(build(snapshot(),[input(2,['yes'])]).ballots.length,1);
  poll.end_time=50;
  assert.throws(()=>build(snapshot(),[input(2,['yes'])]),/Poll is not open/);
 }finally{poll.end_time=saved;}
});

test('sealed poll: commitments while open, reveals while paused, abstain when unrevealed',()=>{
 const {sealedCommitment,sealedSigMessage,revealSigMessage}=require('./separatedPublication.cjs');
 assert.equal(sealedCommitment('poll',['yes'],'5'.repeat(64)),'3a2d24f43ed843d8558c962db33262b49866257a0b58b95381be287a66f9320c');
 const sealedPoll={...poll,sealed:true};
 const snap=(votes=[],voters=[],p=sealedPoll)=>{const records=JSON.stringify({contract:'shyvoting-inspection-v1',poll:p,votes,voters});return {records,records_root:hash('shyvoting-state-v2:poll:poll\0'+records)};};
 const salt='5'.repeat(64),commitment=sealedCommitment('poll',['yes'],salt),nonce='a'.repeat(64);
 const cast={type:2,data:{scoping_id:'poll',voter_pub_key:voter,identity_hash:identity,beacon_block_hash:beacon,beacon_block_height:1,submission_nonce:nonce,commitment,
  idv_attestation_sig:crypto.sign(null,crypto.createHash('sha256').update(voter+'poll'+identity).digest(),authority.privateKey).toString('base64'),
  voter_sig:crypto.sign(null,Buffer.from(sealedSigMessage(2,nonce,'poll',commitment)),device.privateKey).toString('base64')}};
 const first=build(snap(),[cast]);
 assert.deepEqual(first.ballots[0].choices,[]);assert.equal(first.ballots[0].commitment,commitment);assert.equal(first.new_enrollments,1);
 assert.equal(JSON.stringify(first).includes('"yes"'),false);
 // Choices in the clear on a sealed poll, or a cast without a commitment, are refused.
 assert.throws(()=>build(snap(),[input(2,['yes'])]),/commitment/);
 // Retry is idempotent.
 assert.equal(build(snap(first.ballots,first.participants),[cast]).new_enrollments,0);
 const id=first.ballots[0].ballot_id;
 const reveal=(choices,s=salt)=>({type:8,data:{scoping_id:'poll',old_submission_id:id,choices,salt:s,voter_pub_key:voter,submission_nonce:'e'.repeat(64),beacon_block_hash:beacon,beacon_block_height:1,
  voter_sig:crypto.sign(null,Buffer.from(revealSigMessage(id,'poll',choices,s)),device.privateKey).toString('base64')}});
 // Not while open.
 assert.throws(()=>build(snap(first.ballots,first.participants),[reveal(['yes'])]),/paused/);
 const paused={...sealedPoll,status:'closed'};
 const pausedState=snap(first.ballots,first.participants,paused);
 assert.throws(()=>build(pausedState,[reveal(['no'])]),/commitment/);
 assert.throws(()=>build(pausedState,[cast]),/not open/);
 const forged=reveal(['yes']);forged.data.voter_sig=Buffer.alloc(64).toString('base64');
 assert.throws(()=>build(pausedState,[forged]),/device signature/);
 const opened=build(pausedState,[reveal(['yes'])]);
 assert.deepEqual(opened.ballots[0].choices,['yes']);assert.equal(opened.ballots[0].salt,salt);assert.equal(opened.ballots[0].commitment,commitment);
 assert.equal(opened.new_enrollments,0);assert.deepEqual(opened.participants,first.participants);
 assert.equal(JSON.stringify({ballots:opened.ballots,participants:opened.participants}).includes(voter),false);
 assert.equal(opened.changes[0].type,8);assert.equal(opened.changes[0].voter_pub_key,voter,'the reveal carries its key\'s proof for the chain');
});

test('a zk poll passes each cast\'s membership proof to the chain, one tag per batch', () => {
 const zkPoll = { ...poll, zk: true };
 const records = JSON.stringify({ contract: 'shyvoting-inspection-v1', poll: zkPoll, votes: [], voters: [] });
 const state = { records, records_root: hash('shyvoting-state-v2:poll:poll\0' + records) };
 const m = { root: '1'.repeat(64), tag: '2'.repeat(64), proof: Buffer.from('proof').toString('base64') };
 const cast = input(2, ['yes']);
 assert.throws(() => build(state, [cast]), /Invalid membership proof/);
 cast.data.membership = m;
 const release = build(state, [cast]);
 assert.deepEqual(release.changes[0].membership, m);
 const plain = input(2, ['yes']);
 plain.data.membership = m;
 assert.throws(() => build(snapshot(), [plain]), /Unsupported admission envelope/);
});
