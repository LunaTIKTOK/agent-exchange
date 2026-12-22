// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {reconstruct} from '../verified-recipient-shares/recipient.mjs';
import {runAudit,verifyAudit,serializeAudit,verifyAuditJSON} from './relay.mjs';

const roles=['source','target','p0','p1'];
const names=x=>Object.keys(x).sort();
const canonical=x=>Array.isArray(x)?'['+x.map(canonical).join(',')+']':x&&typeof x==='object'?'{'+names(x).map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}':JSON.stringify(x);
const hash=x=>createHash('sha256').update(canonical(x)).digest('base64url');
const change=s=>(s[0]==='0'?'1':'0')+s.slice(1);
const wire=x=>JSON.parse(JSON.stringify(x));
const rejected=fn=>assert.throws(fn,{message:'Audit rejected.'});

test('portable public evidence for exactly two generation-bound releases',{timeout:360000},async t=>{
 await assert.rejects(runAudit('valid'));
 const fixture=await runAudit();
 assert.deepEqual(names(fixture),['anchor','bundle']);
 const {bundle,anchor}=wire(fixture);
 const original=JSON.stringify({bundle,anchor});
 const mutate=(fn)=>{
  const b=structuredClone(bundle),a=structuredClone(anchor);
  fn(b,a,b.episodes[0],b.episodes[1]);
  rejected(()=>verifyAudit(b,a));
 };
 await t.test('public entry point accepts a detached JSON round trip',()=>{
  const result=verifyAudit(bundle,anchor);
  assert.deepEqual(names(bundle),['episodes','history']);
  assert.deepEqual(names(anchor),['generationTip','root','workTips']);
  assert.equal(bundle.history.length,2);assert.equal(bundle.episodes.length,2);
  assert.equal(anchor.generationTip.epoch,2);assert.equal(anchor.workTips.length,2);
  assert.deepEqual(result.generationTip,anchor.generationTip);
  assert.deepEqual(result.workTips,anchor.workTips);
  assert.deepEqual(result.receipts,bundle.episodes.map(e=>e.receipt));
  for(const [i,e] of bundle.episodes.entries()){
   const r=result.receipts[i].body,m=e.authorization.body;
   assert.equal(r.generationEpoch,i+1);assert.equal(r.generationPolicy,result.generationPolicy);
   assert.equal(r.certificateTip,anchor.workTips[i].digest);
   assert.equal(r.artifactDigest,hash(e.artifact));assert.equal(r.commitment,e.artifact.body.commitment);
   assert.equal(r.manifest,hash(m));assert.equal(r.verified,true);
   assert.equal(r.recipient,e.registrations.target.ed);
   assert.equal(m.base.owner,e.registrations.owner.ed);
   assert.equal(m.base.setup,e.registrations.setup.ed);
   assert.equal(m.enrollment,hash(e.enrollment.body));assert.equal(m.descriptor,hash(e.descriptor));
   assert.deepEqual(e.steps.map(s=>s.body.role),['p0','p1']);
   assert.equal(e.steps[0].body.input,hash(e.artifact.body.cipher));
   assert.equal(e.certificate.votes.length,3);
   assert.equal(bundle.history[i].certificate.votes.length,3);
   for(const role of roles){
    assert.deepEqual(e.enrollment.body.ids[role],e.registrations[role]);
    assert.equal(m.receipts[role],hash(e.receipts[role]));
    assert.deepEqual(m.ids[role],e.receipts[role].body.identity);
    assert.equal(e.receipts[role].body.envelope,e.envelopeDigests[role]);
    assert.match(e.envelopeDigests[role],/^[A-Za-z0-9_-]{43}$/);
   }
  }
  assert.equal(result.receipts[1].body.generationTip,anchor.generationTip.digest);
  assert.notEqual(result.receipts[0].body.work,result.receipts[1].body.work);
  assert.equal(JSON.stringify({bundle,anchor}),original);
 });
 await t.test('canonical documents round trip independently and reject ambiguous encodings',()=>{
  const encoded=serializeAudit(bundle,anchor);
  const b=encoded.bundle,a=encoded.anchor;
  assert.equal(b,canonical(bundle));assert.equal(a,canonical(anchor));
  assert.deepEqual(names(encoded),['anchor','bundle']);
  assert.deepEqual(verifyAuditJSON(b,a),verifyAudit(bundle,anchor));
  assert.deepEqual(verifyAuditJSON(Buffer.from(b),Buffer.from(a)),verifyAudit(bundle,anchor));
  rejected(()=>verifyAuditJSON(b));
  rejected(()=>verifyAuditJSON(b,a,true));
  rejected(()=>verifyAuditJSON(bundle,a));
  rejected(()=>verifyAuditJSON(b,anchor));
  rejected(()=>verifyAuditJSON(a,b));
  rejected(()=>serializeAudit(bundle));
  rejected(()=>serializeAudit({...bundle,secret:'unexpected'},anchor));
  rejected(()=>serializeAudit(bundle,{...anchor,extra:true}));
  const duplicate='{"episodes":null,'+b.slice(1);
  const nested=b.replace('"verified":true','"verified":false,"verified":true');
  const duplicateAnchor='{"root":null,'+a.slice(1);
  assert.deepEqual(JSON.parse(duplicate),bundle);
  assert.deepEqual(JSON.parse(nested),bundle);
  assert.deepEqual(JSON.parse(duplicateAnchor),anchor);
  const reordered='{"history":'+canonical(bundle.history)+',"episodes":'+canonical(bundle.episodes)+'}';
  assert.deepEqual(JSON.parse(reordered),bundle);
  const escaped=b.replace('"episodes"','"\\u0065pisodes"');
  assert.deepEqual(JSON.parse(escaped),bundle);
  const exponent=b.replace('"epoch":1','"epoch":1e0');
  assert.deepEqual(JSON.parse(exponent),bundle);
  for(const bad of [duplicate,nested,reordered,escaped,exponent,' '+b,b+'\n','\uFEFF'+b,b+b,b.slice(1),'',Buffer.from([0xff]),Buffer.alloc(1048577,32),'é'.repeat(524289)]){
   rejected(()=>verifyAuditJSON(bad,a));
  }
  for(const bad of [duplicateAnchor,'\uFEFF'+a,a+'\n',Buffer.from([0xc0,0xaf]),'x'.repeat(1048577)])rejected(()=>verifyAuditJSON(b,bad));
  const altered=structuredClone(bundle);altered.episodes[1].receipt.sig=change(altered.episodes[1].receipt.sig);
  rejected(()=>verifyAuditJSON(canonical(altered),a));
  rejected(()=>serializeAudit(altered,anchor));
 });
 await t.test('offline CLI requires separate anchor and emits only the verified summary',()=>{
  const b=canonical(bundle),a=canonical(anchor);
  const invoke=(input,args)=>spawnSync(process.execPath,[fileURLToPath(new URL('./relay.mjs',import.meta.url)),'--verify-audit',...args],{input,encoding:'utf8',timeout:60000,windowsHide:true,shell:false});
  const success=invoke(b,['--anchor-json',a]);
  assert.ifError(success.error);assert.equal(success.status,0);
  const result=verifyAudit(bundle,anchor);
  assert.equal(success.stdout,canonical({verified:true,generationPolicy:result.generationPolicy,generationTip:anchor.generationTip,workTips:anchor.workTips})+'\n');
  const wrong=structuredClone(anchor);wrong.workTips.reverse();
  for(const [input,args] of [[b,[]],[b,['--anchor-json',canonical(wrong)]],[b+'\n',['--anchor-json',a]],[Buffer.alloc(1048577,32),['--anchor-json',a]]]){
   const failure=invoke(input,args);
   assert.ifError(failure.error);assert.equal(failure.status,1);assert.equal(failure.stdout,'');
   assert.match(failure.stderr,/Relay rejected\./);
  }
 });
 await t.test('only explicitly selected public evidence is exported',()=>{
  for(const e of bundle.episodes){
   assert.deepEqual(names(e),['artifact','authorization','certificate','descriptor','enrollment','envelopeDigests','receipt','receipts','registrations','steps']);
   assert.deepEqual(names(e.registrations),['owner','p0','p1','setup','source','target','v0','v1','v2','v3']);
   for(const r of roles){
    assert.deepEqual(names(e.registrations[r].x),['crv','kty','x']);
    assert.equal(e.receipts[r].body.material,r.startsWith('p')?'factor':'blindedGlobal');
    assert.equal(typeof e.receipts[r].body.envelope,'string');
   }
  }
  const forbidden=new Set(['secret','privateKey','d','jwe','envelopes','shares','share','factor','factors','blindedGlobal','blinded','seed','plaintext','payload','salt','synthetic','active','keys','value']);
  function visit(x){
   if(typeof x==='string')assert.doesNotMatch(x,/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
   if(x&&typeof x==='object')for(const [k,v] of Object.entries(x)){assert.ok(!forbidden.has(k),k);visit(v);}
  }
  visit({bundle,anchor});
  const encoded=serializeAudit(bundle,anchor);
  visit(JSON.parse(encoded.bundle));visit(JSON.parse(encoded.anchor));
  assert.deepEqual(names(JSON.parse(encoded.bundle)),['episodes','history']);
 });
 await t.test('requires separate trusted root and exact ordered checkpoints',()=>{
  rejected(()=>verifyAudit(bundle));rejected(()=>verifyAudit(bundle,null));
  rejected(()=>verifyAudit(fixture,anchor));rejected(()=>verifyAudit(bundle,bundle));
  mutate((b,a)=>{b.anchor=a;});
  mutate((b,a)=>{[a.root.owner,a.root.voters[0].key]=[a.root.voters[0].key,a.root.owner];});
  mutate((b,a)=>{a.generationTip.digest=change(a.generationTip.digest);});
  mutate((b,a)=>{a.generationTip.epoch=1;});
  for(const i of [0,1])mutate((b,a)=>{a.workTips[i].digest=change(a.workTips[i].digest);});
  mutate((b,a)=>{a.workTips.reverse();});
  mutate((b,a)=>{a.workTips.pop();});
  mutate((b,a)=>{a.workTips[0].epoch=2;});
  mutate((b,a)=>{a.extra=true;});
 });
 await t.test('independent certified history cannot replace either trust domain',async()=>{
  const foreign=await runAudit();
  const localResult=verifyAudit(bundle,anchor);
  const foreignResult=verifyAudit(foreign.bundle,foreign.anchor);
  assert.notEqual(localResult.generationPolicy,foreignResult.generationPolicy);
  assert.notEqual(anchor.root.owner,foreign.anchor.root.owner);
  assert.notEqual(anchor.generationTip.digest,foreign.anchor.generationTip.digest);
  for(const i of [0,1])assert.notEqual(anchor.workTips[i].digest,foreign.anchor.workTips[i].digest);
  rejected(()=>verifyAudit(foreign.bundle,anchor));
  rejected(()=>verifyAudit(bundle,foreign.anchor));
  rejected(()=>verifyAuditJSON(canonical(foreign.bundle),canonical(anchor)));
  mutate(b=>{b.history=foreign.bundle.history;});
  mutate(b=>{b.episodes=foreign.bundle.episodes;});
  mutate((b,a)=>{a.root=foreign.anchor.root;a.generationTip=foreign.anchor.generationTip;b.history=foreign.bundle.history;});
  mutate((b,a)=>{a.workTips=foreign.anchor.workTips;b.episodes=foreign.bundle.episodes;});
  for(const i of [0,1]){
   mutate(b=>{b.history[i]=foreign.bundle.history[i];});
   mutate(b=>{b.history[i].certificate=foreign.bundle.history[i].certificate;});
   mutate(b=>{b.episodes[i]=foreign.bundle.episodes[i];});
   mutate(b=>{b.episodes[i].certificate=foreign.bundle.episodes[i].certificate;});
   mutate((b,a)=>{b.episodes[i]=foreign.bundle.episodes[i];a.workTips[i]=foreign.anchor.workTips[i];});
  }
 });
 await t.test('rejects generation, roster and signed setup substitutions',()=>{
  mutate(b=>{b.history.reverse();});
  mutate(b=>{b.history[1]=b.history[0];});
  mutate(b=>{b.history[1].certificate=b.history[0].certificate;});
  mutate(b=>{b.history[0].enrollment.proofs.p0=change(b.history[0].enrollment.proofs.p0);});
  mutate(b=>{const m=b.history[1].enrollment.manifest;m.context=change(m.context);});
  mutate(b=>{b.episodes.reverse();});
  mutate(b=>{b.episodes[1]=b.episodes[0];});
  mutate((b,a)=>{b.episodes.reverse();a.workTips.reverse();});
  mutate((b,a)=>{b.history.reverse();b.episodes.reverse();a.workTips.reverse();});
  mutate((b,a,e)=>{[e.registrations.v0,e.registrations.v1]=[e.registrations.v1,e.registrations.v0];});
  mutate((b,a,e)=>{[e.registrations.source.x,e.registrations.target.x]=[e.registrations.target.x,e.registrations.source.x];});
  mutate((b,a,e)=>{e.registrations.p0.x.d='unexpected';});
  mutate((b,a,e)=>{e.registrations.owner.extra=true;});
  mutate((b,a,e)=>{e.enrollment.body.ids.p0.extra=true;});
  mutate((b,a,e)=>{e.receipts.p0.body.envelope=e.envelopeDigests.p1;e.envelopeDigests.p0=e.envelopeDigests.p1;});
  mutate((b,a,e,f)=>{e.registrations=f.registrations;});
  mutate((b,a,e,f)=>{e.registrations.v3=f.registrations.v3;});
  mutate((b,a,e,f)=>{e.registrations.source=f.registrations.source;});
  mutate((b,a,e)=>{e.enrollment.sig=change(e.enrollment.sig);});
  mutate((b,a,e,f)=>{e.descriptor=f.descriptor;});
  mutate((b,a,e)=>{e.authorization.sig=change(e.authorization.sig);});
  for(const r of roles){
   mutate((b,a,e)=>{e.envelopeDigests[r]=change(e.envelopeDigests[r]);});
   mutate((b,a,e)=>{e.receipts[r].sig=change(e.receipts[r].sig);});
   mutate((b,a,e,f)=>{e.receipts[r]=f.receipts[r];e.envelopeDigests[r]=f.envelopeDigests[r];});
  }
 });
 await t.test('independently reconstructs both proof chains and their signed digests',()=>{
  const domain='astra.generation-bound-release.v1';
  const digest=x=>createHash('sha256').update(canonical(x)).digest('hex');
  for(const e of bundle.episodes){
   const m=e.authorization.body,p=e.certificate.authorization.proposal;
   let cipher=e.artifact.body.cipher;
   for(const [i,role] of ['p0','p1'].entries()){
    const s=e.steps[i].body,id=m.ids[role];
    assert.equal(s.input,hash(cipher));assert.equal(s.manifest,hash(m));
    cipher=reconstruct(cipher,s.proof,{source:id.source,recipient:id.target},id.representation);
   }
   assert.equal(e.receipt.body.cipherDigest,hash(cipher));
   assert.equal(p.ciphertext,digest([domain,'ciphertext',cipher]));
   assert.equal(p.evidence,digest([domain,'evidence',e.artifact,e.steps]));
   assert.equal(p.commitment,Buffer.from(e.artifact.body.commitment,'base64url').toString('hex'));
   assert.equal(p.workId,m.base.work);
   for(const role of roles){
    const z=e.receipts[role].body;
    assert.equal(z.enrollment,hash(e.enrollment.body));assert.equal(z.role,role);
    assert.equal(z.pin,role.startsWith('p')?m.ids[role].blind:null);
    if(role.startsWith('p'))assert.equal(z.pin,e.descriptor.body.pins[role]);
   }
  }
 });
 await t.test('rejects intact vote permutations and certificate replay',()=>{
  for(const i of [0,1])for(const section of ['history','episodes']){
   const cert=bundle[section][i].certificate;
   assert.deepEqual(cert.votes.map(v=>v.id),['v0','v1','v2']);
   mutate(b=>{b[section][i].certificate.votes.reverse();});
   mutate(b=>{b[section][i].certificate.votes.pop();});
   mutate(b=>{b[section][i].certificate.votes[2]=b[section][i].certificate.votes[0];});
   mutate(b=>{b[section][i].certificate.votes[1]=b[section][1-i].certificate.votes[1];});
   mutate(b=>{const auth=b[section][i].certificate.authorization;auth.ownerSignature=change(auth.ownerSignature);});
  }
 });
 await t.test('rejects altered ciphertext, ordered proofs, certificates and attestations',()=>{
  mutate((b,a,e)=>{e.artifact.body.cipher=change(e.artifact.body.cipher);});
  mutate((b,a,e)=>{e.artifact.sig=change(e.artifact.sig);});
  mutate((b,a,e)=>{e.steps.reverse();});
  mutate((b,a,e)=>{e.steps.pop();});
  for(const i of [0,1])mutate((b,a,e)=>{e.steps[i].body.proof+='!';});
  mutate((b,a,e,f)=>{e.steps[1]=f.steps[1];});
  mutate((b,a,e,f)=>{e.certificate=f.certificate;});
  mutate((b,a,e)=>{const p=e.certificate.authorization.proposal;p.ciphertext=change(p.ciphertext);});
  mutate((b,a,e)=>{const v=e.certificate.votes[0];v.signature=change(v.signature);});
  mutate((b,a,e)=>{e.certificate.votes[2]=e.certificate.votes[0];});
  mutate((b,a,e,f)=>{e.receipt=f.receipt;});
  mutate((b,a,e,f)=>{f.receipt.sig=change(f.receipt.sig);});
  for(const k of ['artifactDigest','commitment','cipherDigest','certificateTip','generationTip','generationPolicy','manifest','work','challenge'])mutate((b,a,e)=>{e.receipt.body[k]=change(e.receipt.body[k]);});
  mutate((b,a,e)=>{e.receipt.body.verified=false;});
 });
 await t.test('rejects malformed, oversized and non-JSON data without invoking getters',()=>{
  for(const x of [null,{},[],false,'{}',undefined,1n])rejected(()=>verifyAudit(x,anchor));
  mutate(b=>{b.episodes.push(b.episodes[0]);});
  mutate(b=>{delete b.history[0];});
  mutate(b=>{b.episodes.extra=true;});
  mutate(b=>{b.history=new Array(4097);});
  mutate((b,a,e)=>{e.artifact.body.cipher='x'.repeat(1048577);});
  mutate((b,a,e)=>{e.steps[0].body.proof='x'.repeat(98305);});
  mutate((b,a,e)=>{e.authorization.body.base.expires=NaN;});
  mutate((b,a,e)=>{e.receipt.body.work='\ud800';});
  mutate((b,a,e)=>{e.receipts.source.body.jwe='unexpected';});
  mutate(b=>{b.cycle=b;});
  mutate(b=>{let x=b;for(let i=0;i<34;i++)x=x.extra={};});
  mutate(b=>{Object.defineProperty(b,'hidden',{value:true});});
  mutate(b=>{b[Symbol('hidden')]=true;});
  let called=false;
  mutate(b=>{Object.defineProperty(b,'history',{enumerable:true,get(){called=true;return [];}});});
  assert.equal(called,false);
  const traps={getPrototypeOf(){called=true;throw Error('trap');},ownKeys(){called=true;throw Error('trap');},get(){called=true;throw Error('trap');}};
  rejected(()=>verifyAudit(new Proxy(bundle,traps),anchor));
  rejected(()=>verifyAudit(bundle,new Proxy(anchor,traps)));
  rejected(()=>verifyAuditJSON(new Proxy(Buffer.from('{}'),traps),canonical(anchor)));
  mutate(b=>{b.episodes[0]=new Proxy(b.episodes[0],traps);});
  assert.equal(called,false);
 });
 await t.test('signed historical evidence survives expiry without changing signed bytes',()=>{
  const latest=Math.max(...bundle.episodes.map(e=>e.authorization.body.base.expires));
  const now=Date.now;
  try{
   Date.now=()=>latest+86400000;
   assert.ok(bundle.episodes.every(e=>e.authorization.body.base.expires<Date.now()));
   assert.deepEqual(verifyAudit(bundle,anchor).receipts,bundle.episodes.map(e=>e.receipt));
   Date.now=()=>{throw Error('unexpected clock access');};
   assert.deepEqual(verifyAuditJSON(canonical(bundle),canonical(anchor)).receipts,bundle.episodes.map(e=>e.receipt));
  }finally{Date.now=now;}
  mutate((b,a,e)=>{e.authorization.body.base.expires--;});
  assert.equal(JSON.stringify({bundle,anchor}),original);
 });
});
