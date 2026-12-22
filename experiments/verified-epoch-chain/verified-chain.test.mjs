import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {committee,publicHex,sha256} from '../durable-epoch-checkpoint/epoch.mjs';
import {chain,synthetic,anchorOf,openFinal} from './verified-chain.mjs';

const J=JSON.stringify,P=JSON.parse;
const key=()=>generateKeyPairSync('ed25519');
const hash=(tag,x)=>sha256(J([`petit-lapin/verified-chain/v1/${tag}`,x]));
const zero='0'.repeat(64);
function edit(s,f){const x=P(s);f(x);return J(x)}
const reject=fn=>assert.throws(fn);

test('verified epoch chain, three transitions and private delivery boundary',()=>{
 const root=mkdtempSync(join(tmpdir(),'pl-verified-chain-'));
 const owner=key(),agent=key(),keys=Array.from({length:4},key);
 const voters=keys.map((k,i)=>({id:`v${i}`,key:publicHex(k.publicKey)}));
 const text='Petit Lapin synthetic work';
 const f=synthetic('research','work-1',text,owner.publicKey,agent.privateKey,J(voters));
 const m=P(f.manifestJSON),g=chain(f.manifestJSON,f.anchor);
 const d=committee({deployment:m.deployment,workId:m.workId,owner:m.owner,seed:m.commitment,genesis:f.anchor,voters});
 const file=i=>join(root,`v${i}.sqlite`);
 const replicas=keys.map((k,i)=>g.replica(file(i),voters[i].id,k.privateKey,'init'));
 let history='[]',tip=g.genesis;
 const states=[{history,tip}],seen=new Set([m.initial]);
 const open=(delivery=f.delivery(3),blind=f.blindedHex,pub=agent.publicKey)=>openFinal(f.manifestJSON,f.anchor,history,tip,delivery,blind,pub);
 function malicious(h,t,e,ciphertext,tag){
  const prior=P(h).map(r=>r.certificate),checkpoint=P(t);
  const a=d.authorize(owner.privateKey,checkpoint,ciphertext,hash('evidence',P(e)));
  const votes=keys.slice(0,3).map((k,i)=>{
   const r=d.replica(join(root,`${tag}-${i}.sqlite`),voters[i].id,k.privateKey,'init');
   try{return r.vote(a,prior,checkpoint)}finally{r.close()}
  });
  const certificate={authorization:a,votes};
  const next={epoch:checkpoint.epoch+1,digest:d.verifyCertificate(certificate)};
  const rows=[...P(h),{evidence:P(e),certificate}];
  d.history(rows.map(r=>r.certificate),next);
  reject(()=>g.verify(J(rows),J(next)));
  reject(()=>g.append(h,t,e,J(certificate)));
  reject(()=>replicas[3].vote(J(a),h,t,e));
  return {history:J(rows),tip:J(next)};
 }
 try{
  assert.equal(anchorOf(f.manifestJSON),f.anchor);
  function rejectManifest(change){
   const bad=edit(f.manifestJSON,change);
   const independentAnchor=hash('manifest',P(bad));
   reject(()=>anchorOf(bad));
   reject(()=>chain(bad,independentAnchor));
  }
  const encodePin=p=>J(m.representation==='string'?p:{commitment:p});
  rejectManifest(x=>{
   const [a,b]=x.roles[0].statements;
   [a.pin,b.pin]=[b.pin,a.pin];
  });
  rejectManifest(x=>x.roles[0].statements[0].pin=encodePin('invalid'));
  rejectManifest(x=>x.roles[0].statements[0].pin=' '+x.roles[0].statements[0].pin);
  rejectManifest(x=>{
   const s=x.roles[0].statements[0];
   s.pin=J({commitment:s.pointHex,extra:true});
  });
  rejectManifest(x=>x.publicKeys[0]=zero);
  rejectManifest(x=>x.roles[0].blind=J(zero));
  rejectManifest(x=>{
   const s=x.roles[0].statements[0];
   s.pointHex=zero;s.pin=encodePin(zero);
  });
  rejectManifest(x=>x.agent=zero);
  rejectManifest(x=>x.owner=x.agent);
  rejectManifest(x=>x.agent=x.voters[0].key);
  rejectManifest(x=>x.agent='302a300506032b656e032100'+x.agent.slice(24));
  rejectManifest(x=>x.owner=x.owner+'00');
  assert.equal(m.roles.length,2);assert.equal(m.publicKeys.length,4);
  assert.equal(new Set(m.roles.flatMap(r=>r.statements.map(s=>s.pin))).size,8);
  reject(()=>chain(f.manifestJSON,zero));
  reject(()=>anchorOf(' '+f.manifestJSON));
  reject(()=>anchorOf(f.manifestJSON+'\n'));
  reject(()=>anchorOf('{"workId":"duplicate",'+f.manifestJSON.slice(1)));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.workId='other')));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.deployment='other')));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles.reverse())));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles[0].blind=x.roles[1].blind)));
  for(let i=0;i<4;i++){
   const next=(i+1)%4;
   reject(()=>anchorOf(edit(f.manifestJSON,x=>x.contexts[i]=x.contexts[next])));
   reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles[0].statements[i].proof=x.roles[0].statements[next].proof)));
   reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles[0].statements[i].pointHex=x.roles[1].statements[i].pointHex)));
   reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles[0].statements[i].proof='{}'.repeat(8193))));
   const delivery=P(f.delivery(i));assert.equal(delivery.epoch,i);assert.equal(delivery.context,m.contexts[i]);
   assert.deepEqual(Object.keys(delivery),['epoch','context','shares']);
   assert.equal(delivery.shares.length,2);
  }
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.roles[0].statements[0].pin='x'.repeat(8193))));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.initial={data:m.initial})));
  reject(()=>g.verify([],tip));reject(()=>g.verify(' '.repeat(1048577),tip));
  reject(()=>g.verify('[]',J({epoch:0,digest:zero})));
  reject(()=>g.verify('[]',J({epoch:4,digest:f.anchor})));
  reject(()=>g.transform(history,tip,edit(f.rolesJSON,x=>x.reverse())));
  reject(()=>g.transform(history,tip,edit(f.rolesJSON,x=>x[0].rekey=x[1].rekey)));
  reject(()=>g.transform(history,tip,edit(f.rolesJSON,x=>x[0].value=x[0].rekey)));
  reject(()=>open());
  let oldProofs;
  for(let i=0;i<3;i++){
   const e=g.transform(history,tip,f.rolesJSON);
   const authorize=x=>g.authorize(owner.privateKey,history,tip,x);
   const a=authorize(e),proposal=P(a).proposal;
   assert.equal(P(e).input,P(g.verify(history,tip)).cipher);
   assert(P(e).proofs.every(p=>typeof p==='string'));
   reject(()=>authorize(' '+e));reject(()=>authorize('x'.repeat(262145)));
   reject(()=>authorize(edit(e,x=>x.proofs[0]={})));
   reject(()=>authorize(edit(e,x=>x.proofs[0]='x'.repeat(65537))));
   reject(()=>authorize(edit(e,x=>x.proofs[0]=x.proofs[0].slice(0,-1))));
   for(const change of [x=>x.proofs.reverse(),x=>x.previous=zero,x=>x.input+='A',x=>x.from='elsewhere',x=>x.to='elsewhere',x=>x.workId='wrong',x=>x.deployment='wrong',x=>x.commitment=zero,x=>x.epoch++,x=>x.extra=true])reject(()=>authorize(edit(e,change)));
   reject(()=>replicas[0].vote(edit(a,x=>x.proposal.evidence=zero),history,tip,e));
   reject(()=>replicas[0].vote(edit(a,x=>x.proposal.ciphertext=zero),history,tip,e));
   reject(()=>replicas[0].vote(edit(a,x=>x.ownerSignature='0'.repeat(128)),history,tip,e));
   if(i===0){
    oldProofs=P(e).proofs;
    const bad=malicious(history,tip,e,zero,'digest');
    reject(()=>g.transform(bad.history,bad.tip,f.rolesJSON));
    reject(()=>g.authorize(owner.privateKey,bad.history,bad.tip,e));
    malicious(history,tip,edit(e,x=>x.previous=zero),proposal.ciphertext,'previous');
    malicious(history,tip,edit(e,x=>x.proofs.reverse()),proposal.ciphertext,'role');
   }else{
    const replay=edit(e,x=>x.proofs=oldProofs);
    reject(()=>authorize(replay));
    malicious(history,tip,replay,proposal.ciphertext,`replay-${i}`);
   }
   const votes=replicas.slice(0,3).map(r=>P(r.vote(a,history,tip,e)));
   const cert=J({authorization:P(a),votes});
   reject(()=>g.append(history,tip,e,edit(cert,x=>x.votes.pop())));
   reject(()=>g.append(history,tip,e,edit(cert,x=>x.votes[2]=x.votes[0])));
   reject(()=>g.append(history,tip,e,edit(cert,x=>x.votes[0].signature='0'.repeat(128))));
   const next=P(g.append(history,tip,e,cert));
   history=next.history;tip=next.tip;
   const state=P(g.verify(history,tip));assert.equal(state.tip.epoch,i+1);
   assert.equal(hash('cipher',state.cipher),proposal.ciphertext);
   assert(!seen.has(state.cipher));seen.add(state.cipher);
   replicas.forEach(r=>r.observe(history,tip));
   states.push({history,tip});
   reject(()=>g.verify(history,states[i].tip));
   reject(()=>g.verify(states[i].history,tip));
   if(i<2)reject(()=>open());
  }
  assert.equal(seen.size,4);assert.equal(open(),f.artifactJSON);
  assert.equal(P(open()).text,text);
  reject(()=>g.transform(history,tip,f.rolesJSON));
  reject(()=>g.verify(history,J({epoch:3,digest:zero})));
  reject(()=>g.verify(edit(history,x=>x[1].evidence.proofs[0]=oldProofs[0]),tip));
  reject(()=>g.verify(edit(history,x=>x[2].evidence.previous=zero),tip));
  const before=g.verify(history,tip),final=f.delivery(3);
  const substituted=edit(final,x=>x.shares[0].value=P(f.delivery(2)).shares[0].value);
  reject(()=>open(substituted));assert.equal(g.verify(history,tip),before);
  reject(()=>open(edit(final,x=>x.shares.reverse())));
  reject(()=>open(edit(final,x=>x.shares[0].value=zero)));
  reject(()=>open(edit(final,x=>x.epoch=2)));
  reject(()=>open(edit(final,x=>x.context=m.contexts[2])));
  reject(()=>open(edit(final,x=>x.previous=P(f.delivery(2)))));
  reject(()=>open(f.delivery(2)));reject(()=>open(final,zero));
  const other=synthetic('research','work-2',text,owner.publicKey,agent.privateKey,J(voters));
  assert.notEqual(other.blindedHex,f.blindedHex);
  reject(()=>open(final,other.blindedHex));
  assert.equal(open(final,f.blindedHex),f.artifactJSON);
  reject(()=>open(final,f.blindedHex,owner.publicKey));
  reject(()=>open('x'.repeat(4097)));
  assert.equal(g.verify(history,tip),before);
  const packageJSON=J({manifest:m,history:P(history),tip:P(tip)});
  const privateValues=[text,P(f.artifactJSON).salt,P(f.artifactJSON).signature,f.blindedHex,...P(f.rolesJSON).map(r=>r.rekey)];
  for(let i=0;i<4;i++)for(const s of P(f.delivery(i)).shares){
   privateValues.push(s.value);if(i<3)assert(!final.includes(s.value));
  }
  for(const value of privateValues)assert(!packageJSON.includes(value));
  for(const value of [text,P(f.artifactJSON).salt,P(f.artifactJSON).signature,f.blindedHex,...P(f.rolesJSON).map(r=>r.rekey)])assert(!final.includes(value));
  for(const role of m.roles){
   assert(!final.includes(role.blind));
   for(const s of role.statements){
    assert(!final.includes(s.pointHex));
    assert(!final.includes(s.pin));
    assert(!final.includes(s.proof));
   }
  }
  for(const share of P(final).shares)assert.deepEqual(Object.keys(share),['id','value']);
  assert(!packageJSON.includes('"shares":'));assert(!packageJSON.includes('"rekey":'));
  replicas[0].close();replicas[0]=g.replica(file(0),voters[0].id,keys[0].privateKey,'reopen');
  reject(()=>replicas[0].observe(states[1].history,states[1].tip));
  const first=P(history)[0];
  reject(()=>replicas[0].vote(J(first.certificate.authorization),states[0].history,states[0].tip,J(first.evidence)));
  replicas[0].observe(history,tip);
  assert.equal(open(),f.artifactJSON);
 }finally{for(const r of replicas)r.close()}
});
