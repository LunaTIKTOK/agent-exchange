import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {committee,publicHex,sha256} from '../durable-epoch-checkpoint/epoch.mjs';
import {chain,synthetic,anchorOf} from './chain.mjs';

const J=JSON.stringify,P=JSON.parse;
const key=()=>generateKeyPairSync('ed25519');
const hash=(tag,x)=>sha256(J([`petit-lapin/chain/v1/${tag}`,x]));
function edit(s,f){const x=P(s);f(x);return J(x)}

test('three blind rekeys, anchored certificates and durable locks',()=>{
 const root=mkdtempSync(join(tmpdir(),'pl-chain-'));
 const owner=key(),agent=key(),keys=Array.from({length:4},key);
 const voters=keys.map((k,i)=>({id:`v${i}`,key:publicHex(k.publicKey)}));
 const f=synthetic('research','work-1','Petit Lapin synthetic work',owner.publicKey,agent.privateKey,J(voters));
 const m=P(f.manifestJSON),g=chain(f.manifestJSON,f.anchor);
 const d=committee({deployment:m.deployment,workId:m.workId,owner:m.owner,seed:m.commitment,genesis:f.anchor,voters});
 const file=i=>join(root,`v${i}.sqlite`);
 const replicas=keys.map((k,i)=>g.replica(file(i),voters[i].id,k.privateKey,'init'));
 let history='[]',tip=g.genesis;
 const states=[{history,tip}],seen=new Set([J(m.initial)]);
 const reject=fn=>assert.throws(fn);
 // Independent malicious replicas simulate valid signatures over unchecked data.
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
  reject(()=>chain(edit(f.manifestJSON,x=>x.pins[0].reverse()),f.anchor));
  reject(()=>chain(edit(f.manifestJSON,x=>x.workId='other'),f.anchor));
  reject(()=>chain(edit(f.manifestJSON,x=>x.contexts[2]=x.contexts[1]),f.anchor));
  reject(()=>g.verify('[]',J({epoch:0,digest:'0'.repeat(64)})));
  reject(()=>g.verify([],tip));
  reject(()=>g.verify(' '.repeat(1048577),tip));
  reject(()=>f.open(history,tip));
  assert.equal(typeof m.initial,'string');
  assert(m.pins.flat().every(p=>typeof p==='string'));
  for(let i=0;i<4;i++){
   const altered=edit(f.manifestJSON,x=>{const c=x.contexts[i];x.contexts[i]=c.slice(0,-1)+(c.endsWith('0')?'1':'0')});
   reject(()=>anchorOf(altered));
  }
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.workId='other')));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.deployment='other')));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.initial={type:'string',data:m.initial})));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.pins[0][0]={})));
  reject(()=>anchorOf(edit(f.manifestJSON,x=>x.pins[0][0]='x'.repeat(8193))));
  reject(()=>g.transform(history,tip,edit(f.rolesJSON,x=>x[1].rekey=x[0].rekey)));
  reject(()=>g.transform(history,tip,edit(f.rolesJSON,x=>x.reverse())));
  let oldProofs;
  for(let i=0;i<3;i++){
   const e=g.transform(history,tip,f.rolesJSON);
   const authorize=x=>g.authorize(owner.privateKey,history,tip,x);
   const a=authorize(e),proposal=P(a).proposal;
   assert(P(e).proofs.every(p=>typeof p==='string'));
   reject(()=>authorize(edit(e,x=>x.proofs[0]={})));
   reject(()=>authorize(edit(e,x=>x.proofs[0]='x'.repeat(65537))));
   reject(()=>authorize(edit(e,x=>x.commitment='0'.repeat(64))));
   for(const change of [x=>x.proofs.reverse(),x=>x.previous='0'.repeat(64),x=>x.input='0'.repeat(64),x=>x.from='elsewhere',x=>x.to='elsewhere',x=>x.workId='wrong',x=>x.epoch++,x=>x.extra=true])reject(()=>authorize(edit(e,change)));
   reject(()=>replicas[0].vote(edit(a,x=>x.proposal.evidence='0'.repeat(64)),history,tip,e));
   reject(()=>replicas[0].vote(edit(a,x=>x.proposal.ciphertext='0'.repeat(64)),history,tip,e));
   if(i===0){
    oldProofs=P(e).proofs;
    const bad=malicious(history,tip,e,'0'.repeat(64),'digest');
    reject(()=>g.transform(bad.history,bad.tip,f.rolesJSON));
    reject(()=>g.authorize(owner.privateKey,bad.history,bad.tip,e));
    reject(()=>replicas[3].observe(bad.history,bad.tip));
    const reordered=edit(e,x=>x.proofs.reverse());
    malicious(history,tip,reordered,proposal.ciphertext,'reordered');
    const wrong=edit(f.manifestJSON,x=>x.pins[0].reverse());
    const other=chain(wrong,anchorOf(wrong));
    reject(()=>other.authorize(owner.privateKey,'[]',other.genesis,edit(e,x=>x.previous=P(other.genesis).digest)));
   }else{
    const replay=edit(e,x=>x.proofs=oldProofs);reject(()=>authorize(replay));
    for(let j=0;j<2;j++)reject(()=>authorize(edit(e,x=>x.proofs[j]=oldProofs[j])));
    malicious(history,tip,replay,proposal.ciphertext,`replay${i}`);
    malicious(history,tip,edit(e,x=>x.input='0'.repeat(64)),proposal.ciphertext,`input${i}`);
   }
   const votes=replicas.slice(0,3).map(r=>P(r.vote(a,history,tip,e)));
   const certificate={authorization:P(a),votes};
   if(i===0){
    replicas[0].close();replicas[0]=g.replica(file(0),'v0',keys[0].privateKey,'reopen');
    const conflict=d.authorize(owner.privateKey,P(tip),'1'.repeat(64),proposal.evidence);
    // Exercise the underlying durable lock independently of the proof gate.
    replicas[0].close();const raw=d.replica(file(0),'v0',keys[0].privateKey,'reopen');
    try{reject(()=>raw.vote(conflict,[],P(tip)))}finally{raw.close()}
    replicas[0]=g.replica(file(0),'v0',keys[0].privateKey,'reopen');
   }
   ({history,tip}=P(g.append(history,tip,e,J(certificate))));
   states.push({history,tip});
   const state=P(g.verify(history,tip));assert.equal(state.tip.epoch,i+1);
   assert.equal(hash('cipher',state.cipher),proposal.ciphertext);
   assert(!seen.has(J(state.cipher)));seen.add(J(state.cipher));
   for(const r of replicas)r.observe(history,tip);
   if(i<2)reject(()=>f.open(history,tip));
  }
  assert.equal(seen.size,4);assert.equal(f.open(history,tip),f.artifactJSON);
  assert.equal(P(f.artifactJSON).text,'Petit Lapin synthetic work');
  for(const s of states.slice(0,3))reject(()=>g.verify(s.history,tip));
  reject(()=>g.verify(edit(history,x=>x[0].evidence.proofs.reverse()),tip));
  reject(()=>g.verify(edit(history,x=>x[1].certificate.votes.reverse().pop()),tip));
  reject(()=>g.verify(edit(history,x=>x[2].evidence.previous=x[0].evidence.previous),tip));
  reject(()=>g.transform(history,tip,f.rolesJSON));
  replicas[3].close();replicas[3]=g.replica(file(3),'v3',keys[3].privateKey,'reopen');
  reject(()=>replicas[3].observe(states[1].history,states[1].tip));
  replicas[3].observe(history,tip);
 }finally{for(const r of replicas)r.close()}
});
