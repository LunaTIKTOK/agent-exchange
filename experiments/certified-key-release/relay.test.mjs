// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey,verify} from 'node:crypto';
import {run,variants,transportProbe} from './relay.mjs';

const domain='astra.certified-key-release.v1';
const names=o=>Object.keys(o).sort();
const canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v&&typeof v==='object'?'{'+names(v).map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
const timeout=180000;

function publicKey(s){
 const der=Buffer.from(s,'base64url');
 assert.equal(der.length,44);
 assert.equal(der.toString('base64url'),s);
 const key=createPublicKey({key:der,format:'der',type:'spki'});
 assert.equal(key.asymmetricKeyType,'ed25519');
 assert.deepEqual(key.export({format:'der',type:'spki'}),der);
 return key;
}

function checkReceipt(out){
 assert.deepEqual(names(out),['receipt','recipient']);
 assert.deepEqual(names(out.receipt),['body','sig']);
 const {body,sig}=out.receipt;
 assert.deepEqual(names(body),['artifactDigest','certificateTip','challenge','cipherDigest','commitment','manifest','owner','recipient','verified','work']);
 assert.equal(body.recipient,out.recipient);
 assert.notEqual(body.owner,body.recipient);
 assert.equal(body.verified,true);
 assert.match(body.certificateTip,/^[0-9a-f]{64}$/);
 assert.notEqual(body.certificateTip,'0'.repeat(64));
 const serialized=JSON.stringify(out);
 assert.equal(/"(?:material|factor|blindedGlobal|seed|secret|share|plaintext|synthetic|salt|jwe|proof|envelopes|ids|pins|steps|votes|authorization|artifact|cipher|validators)"\s*:/.test(serialized),false);
 const {certificateTip,...rest}=body;
 assert.equal(/[a-f0-9]{64}/.test(JSON.stringify({...out,receipt:{body:rest,sig}})),false);
 for(const k of ['work','manifest','cipherDigest','artifactDigest','commitment','challenge']){
  assert.match(body[k],/^[A-Za-z0-9_-]{43}$/);
  const decoded=Buffer.from(body[k],'base64url');
  assert.equal(decoded.length,32);
  assert.equal(decoded.toString('base64url'),body[k]);
 }
 const signature=Buffer.from(sig,'base64url');
 assert.equal(signature.length,64);
 assert.equal(signature.toString('base64url'),sig);
 const key=publicKey(out.recipient),owner=publicKey(body.owner);
 const valid=(b,d=domain,k=key,s=signature)=>verify(null,Buffer.from(canonical([d,'receipt',b])),k,s);
 assert.ok(valid(body));
 assert.equal(valid({...body,verified:false}),false);
 assert.equal(valid({...body,work:body.manifest}),false);
 assert.equal(valid({...body,certificateTip:(certificateTip[0]==='0'?'1':'0')+certificateTip.slice(1)}),false);
 assert.equal(valid(rest),false);
 for(const k of ['commitment','artifactDigest','challenge','cipherDigest','owner','recipient','manifest'])assert.equal(valid({...body,[k]:body[k]+'A'}),false);
 assert.equal(valid(body,'astra.sealed-provisioning.v1'),false);
 assert.equal(valid(body,'astra.certified-provisioning.v1'),false);
 assert.equal(valid(body,domain,owner),false);
 const damaged=Buffer.from(signature);damaged[0]^=1;
 assert.equal(valid(body,domain,key,damaged),false);
}

test('certified release returns only a signed recipient attestation',{timeout},async()=>{
 checkReceipt(await run());
});

test('independent runs generate fresh identities, work and certified tips',{timeout:360000},async()=>{
 const first=await run('valid'),second=await run('valid');
 checkReceipt(first);checkReceipt(second);
 for(const k of ['owner','recipient','work','challenge','manifest','artifactDigest','cipherDigest','commitment','certificateTip'])assert.notEqual(first.receipt.body[k],second.receipt.body[k]);
});

// Each tuple fixes the phase, failure origin, reason and observed target envelope count.
const failures={
 'corrupt-jwe':['delivery','protocol','invalid',0],
 'wrong-key':['delivery','protocol','invalid',0],
 'wrong-role':['delivery','parent','invalid',0],
 'wrong-context':['delivery','parent','invalid',0],
 'altered-proof':['delivery','protocol','share-invalid',0],
 'duplicate':['duplicate','protocol','duplicate-share',0],
 'forged-owner':['authorization','protocol','invalid',0],
 'swapped-proof':['receive','protocol','input-mismatch',2],
 'wrong-share':['delivery','protocol','share-invalid',0],
 'replay':['replay','protocol','invalid',0],
 'bad-pin':['pin','protocol','invalid',0],
 'malformed-envelope':['issue','parent','invalid',0],
 'swapped-setup':['provision','protocol','invalid',0],
 'corrupt-setup':['provision','protocol','invalid',0],
 'forged-setup':['provision','protocol','invalid',0],
 'malformed-enrollment':['enrollment','protocol','invalid',0],
 'enrollment-replay':['enrollment-replay','protocol','invalid',0],
 'wrong-setup-factor':['provision','protocol','invalid',0],
 'wrong-receipt':['finalization','protocol','invalid',0],
 'owner-replay':['owner-replay','protocol','invalid',0],
 'before-final':['before-final','protocol','invalid',0],
 'missing-votes':['proxy-release','protocol','certificate-invalid',0],
 'duplicate-votes':['proxy-release','protocol','certificate-invalid',0],
 'unknown-vote':['proxy-release','protocol','certificate-invalid',0],
 'corrupted-signature':['proxy-release','protocol','certificate-invalid',0],
 'false-evidence':['vote','protocol','invalid',0],
 'certificate-substitution':['proxy-release','protocol','certificate-invalid',0],
 'artifact-substitution':['receive','protocol','input-mismatch',2],
 'step-substitution':['receive','protocol','input-mismatch',2],
 'unauthorized-receive':['unauthorized-receive','protocol','release-required',0],
 'transition-replay':['transition-replay','protocol','invalid',0],
 'validator-base':['validator-authorization','protocol','invalid',0],
 'validator-registration':['validator-pin','protocol','invalid',0],
 'validator-authorization':['validator-authorization','protocol','invalid',0],
 'validator-replay':['validator-replay','protocol','invalid',0],
 'early-target-issue':['early-target-issue','protocol','transform-required',0],
 'uncertified-target-issue':['uncertified-target-issue','protocol','certificate-required',0],
 'missing-target-share':['missing-target-share','protocol','key-incomplete',1],
 'duplicate-release':['duplicate-release','protocol','release-used',1],
 'wrong-certificate-tip':['target-accept','protocol','tip-mismatch',2],
 'foreign-target-certificate':['target-authorization','protocol','certificate-invalid',0],
 'wrong-target-share':['target-accept','protocol','share-invalid',2],
 'missing-release-authorization':['target-accept','protocol','release-required',1],
 'alternate-certificate':['receive','protocol','input-mismatch',2],
 'duplicate-target-share':['duplicate-target-share','protocol','duplicate-share',1],
 'release-replay':['release-replay','protocol','authorization-used',0]
};
test('rejection frame followed by abnormal exit is transport failure',{timeout},async()=>{
 assert.equal(await transportProbe('crash'),'transport');
});

test('unanswered request is a timeout even after successful registration',{timeout},async()=>{
 assert.equal(await transportProbe('timeout'),'timeout');
});

test('transport probes accept only fixed synthetic modes',async()=>{
 for(const mode of ['valid','unknown',null,{},()=>true])await assert.rejects(transportProbe(mode));
});
for(const [mode,[phase,kind,reason,targetEnvelopes]] of Object.entries(failures)){
 test('rejects '+mode+' during '+phase,{timeout:['certificate-substitution','foreign-target-certificate'].includes(mode)?360000:timeout},async()=>{
  await assert.rejects(run(mode),err=>{
   assert.equal(err.message,'relay rejected at '+phase);
   assert.equal(err.phase,phase);
   assert.equal(err.kind,kind);
   assert.equal(err.reason,reason);
   assert.equal(err.targetEnvelopes,targetEnvelopes);
   assert.equal(err.preCertEnvelopes,0);
   assert.deepEqual(names(err),['kind','phase','preCertEnvelopes','reason','targetEnvelopes']);
   return true;
  });
 });
}

test('only the enumerated synthetic modes are accepted',async()=>{
 assert.ok(Object.isFrozen(variants));
 assert.deepEqual([...variants].sort(),['valid',...Object.keys(failures)].sort());
 assert.equal(new Set(variants).size,variants.length);
 await assert.rejects(run('unknown'));
 await assert.rejects(run(()=>true));
 await assert.rejects(run({variant:'valid'}));
 await assert.rejects(run(null));
});
