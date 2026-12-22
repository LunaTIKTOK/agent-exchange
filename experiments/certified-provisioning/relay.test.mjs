// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey,verify} from 'node:crypto';
import {run,variants} from './relay.mjs';

const domain='astra.certified-provisioning.v1';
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
 for(const k of ['commitment','artifactDigest','challenge','cipherDigest','owner','recipient','manifest']){
  assert.equal(valid({...body,[k]:body[k]+'A'}),false);
 }
 assert.equal(valid(body,'astra.sealed-provisioning.v1'),false);
 assert.equal(valid(body,domain,owner),false);
 const damaged=Buffer.from(signature);damaged[0]^=1;
 assert.equal(valid(body,domain,key,damaged),false);
}

test('certified one-hop relay returns only a signed recipient attestation',{timeout},async()=>{
 checkReceipt(await run());
});

test('independent runs generate fresh identities, work and certified tips',{timeout:360000},async()=>{
 const first=await run('valid'),second=await run('valid');
 checkReceipt(first);checkReceipt(second);
 for(const k of ['owner','recipient','work','challenge','manifest','artifactDigest','commitment','cipherDigest','certificateTip']){
  assert.notEqual(first.receipt.body[k],second.receipt.body[k]);
 }
});

const failures={
 'corrupt-jwe':'delivery','wrong-key':'delivery','wrong-role':'delivery',
 'wrong-context':'delivery','altered-proof':'delivery','duplicate':'duplicate',
 'forged-owner':'authorization','swapped-proof':'receive','wrong-share':'delivery','replay':'replay',
 'bad-pin':'pin','malformed-envelope':'issue',
 'swapped-setup':'provision','corrupt-setup':'provision','forged-setup':'provision',
 'malformed-enrollment':'enrollment','enrollment-replay':'enrollment-replay',
 'wrong-setup-factor':'provision','wrong-receipt':'finalization',
 'owner-replay':'owner-replay','before-final':'before-final',
 'missing-votes':'receive','duplicate-votes':'receive','unknown-vote':'receive',
 'corrupted-signature':'receive','false-evidence':'vote',
 'certificate-substitution':'receive','artifact-substitution':'receive','step-substitution':'receive',
 'unauthorized-receive':'unauthorized-receive','transition-replay':'transition-replay',
 'validator-base':'validator-authorization','validator-registration':'validator-pin',
 'validator-authorization':'validator-authorization','validator-replay':'validator-replay'
};
for(const [mode,phase] of Object.entries(failures)){
 test('rejects '+mode+' during '+phase,{timeout:mode==='certificate-substitution'?360000:timeout},async()=>{
  await assert.rejects(run(mode),{message:'relay rejected at '+phase});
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
