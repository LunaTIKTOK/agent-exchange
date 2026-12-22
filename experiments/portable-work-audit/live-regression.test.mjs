// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey,verify} from 'node:crypto';
import {run,variants,transportProbe} from './relay.mjs';

const D='astra.generation-bound-release.v1';
const timeout=360000;
const names=x=>Object.keys(x).sort();
const canonical=x=>Array.isArray(x)?'['+x.map(canonical).join(',')+']':x&&typeof x==='object'?'{'+names(x).map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}':JSON.stringify(x);
function decode(s,n){
 assert.equal(typeof s,'string');assert.match(s,/^[A-Za-z0-9_-]+$/);
 const b=Buffer.from(s,'base64url');assert.equal(b.length,n);assert.equal(b.toString('base64url'),s);return b;
}
function publicKey(s){
 const der=decode(s,44),k=createPublicKey({key:der,type:'spki',format:'der'});
 assert.equal(k.asymmetricKeyType,'ed25519');assert.deepEqual(k.export({type:'spki',format:'der'}),der);return k;
}
function digest(s){assert.match(s,/^[0-9a-f]{64}$/);assert.notEqual(s,'0'.repeat(64));}
function checkReceipt(receipt,policy,epoch){
 assert.deepEqual(names(receipt),['body','sig']);
 const {body,sig}=receipt;
 assert.deepEqual(names(body),['artifactDigest','certificateTip','challenge','cipherDigest','commitment','generationEpoch','generationPolicy','generationTip','manifest','owner','recipient','verified','work']);
 assert.equal(body.generationPolicy,policy);assert.equal(body.generationEpoch,epoch);assert.equal(body.verified,true);
 for(const k of ['generationPolicy','generationTip','certificateTip'])digest(body[k]);
 assert.notEqual(body.generationTip,body.certificateTip);
 assert.notEqual(body.owner,body.recipient);
 for(const k of ['artifactDigest','challenge','cipherDigest','commitment','manifest','work'])decode(body[k],32);
 const key=publicKey(body.recipient),owner=publicKey(body.owner),signature=decode(sig,64);
 const valid=(b,d=D,k=key)=>verify(null,Buffer.from(canonical([d,'receipt',b])),k,signature);
 assert.equal(valid(body),true);assert.equal(valid(body,D,owner),false);
 assert.equal(valid(body,'astra.certified-key-release.v1'),false);
 for(const k of ['generationPolicy','generationTip','certificateTip']){
  const changed=(body[k][0]==='0'?'1':'0')+body[k].slice(1);
  assert.equal(valid({...body,[k]:changed}),false);
 }
 assert.equal(valid({...body,generationEpoch:3-epoch}),false);
 assert.equal(valid({...body,verified:false}),false);
 for(const k of ['generationEpoch','generationTip','generationPolicy','manifest','work','challenge','artifactDigest','cipherDigest','commitment']){
  const altered={...body};delete altered[k];assert.equal(valid(altered),false);
 }
 return body;
}

test('two complete releases share one generation policy and advance consecutively',{timeout},async()=>{
 const out=await run();assert.deepEqual(names(out),['generationPolicy','receipts']);digest(out.generationPolicy);
 assert.equal(out.receipts.length,2);
 const [a,b]=out.receipts.map((r,i)=>checkReceipt(r,out.generationPolicy,i+1));
 for(const k of ['generationTip','certificateTip','manifest','work','challenge','owner','recipient','artifactDigest','cipherDigest','commitment'])assert.notEqual(a[k],b[k],k);
 assert.equal(new Set([a.owner,a.recipient,b.owner,b.recipient]).size,4);
 assert.equal(/"(?:secret|material|share|factor|blindedGlobal|seed|plaintext|synthetic|salt|jwe|proofs?|envelopes|ids|pins|steps|votes|authorization|artifact|cipher|validators|history|privateKey)"\s*:/.test(JSON.stringify(out)),false);
});

const cases=[
 ['missing-generation','generation-required','protocol','generation-required',0,false],
 ['early-generation-setup','early-generation-setup','protocol','generation-required',0,false],
 ['invalid-generation','generation-admission','protocol','generation-invalid',0,false],
 ['previous-generation','generation-admission','protocol','generation-invalid',0,false],
 ['foreign-generation','generation-admission','protocol','generation-invalid',0,false],
 ['mixed-generation','generation-proof','protocol','generation-invalid',0,false],
 ['stale-generation','generation-bootstrap','protocol','generation-invalid',0,false],
 ['generation-replay','generation-replay','protocol','generation-used',0,false,true],
 ['generation-receipt','receipt','parent','invalid',2,true],
 ['early-target-issue','early-target-issue','protocol','transform-required',0,true],
 ['uncertified-target-issue','uncertified-target-issue','protocol','certificate-required',0,true],
 ['missing-votes','proxy-release','protocol','certificate-invalid',0,true],
 ['wrong-target-share','target-accept','protocol','share-invalid',2,true],
 ['missing-release-authorization','target-accept','protocol','release-required',1,true],
 ['foreign-target-certificate','target-authorization','protocol','certificate-invalid',0,true],
 ['duplicate-release','duplicate-release','protocol','release-used',1,true],
 ['missing-target-share','missing-target-share','protocol','key-incomplete',1,true]
];
for(const [mode,phase,kind,reason,count,started,admitted=started] of cases){
 test('rejects '+mode+' at '+phase,{timeout},async()=>{
  assert.ok(variants.includes(mode));
  await assert.rejects(run(mode),err=>{
   assert.equal(err.message,'relay rejected at '+phase);
   assert.equal(err.phase,phase);assert.equal(err.kind,kind);assert.equal(err.reason,reason);
   assert.equal(err.targetEnvelopes,count);assert.equal(err.preCertEnvelopes,0);
   assert.equal(err.setupStarted,started);assert.equal(err.generationAdmitted,admitted);
   assert.equal(err.preAdmissionSetupResponses,0);
   assert.deepEqual(names(err),['generationAdmitted','kind','phase','preAdmissionSetupResponses','preCertEnvelopes','reason','setupStarted','targetEnvelopes']);
   return true;
  });
 });
}

test('fixed modes only',async()=>{
 assert.ok(Object.isFrozen(variants));assert.equal(new Set(variants).size,variants.length);
 for(const mode of ['unknown','../relay.mjs','--custodian',{},null,()=>true])await assert.rejects(run(mode));
 for(const mode of ['valid','unknown',{},null])await assert.rejects(transportProbe(mode));
});

test('fixed transport probes distinguish crashes and timeouts',{timeout},async()=>{
 assert.equal(await transportProbe('crash'),'transport');assert.equal(await transportProbe('timeout'),'timeout');
});
