// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey,verify} from 'node:crypto';
import {run,variants} from './relay.mjs';

const domain='astra.sealed-provisioning.v1';
const names=o=>Object.keys(o).sort();
const canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v&&typeof v==='object'?'{'+names(v).map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);

test('actual one-hop relay returns only a signed recipient attestation',{timeout:180000},async()=>{
 const out=await run();
 assert.deepEqual(names(out),['receipt','recipient']);
 assert.deepEqual(names(out.receipt),['body','sig']);
 const {body,sig}=out.receipt;
 assert.deepEqual(names(body),['artifactDigest','challenge','cipherDigest','commitment','manifest','owner','recipient','verified','work']);
 assert.equal(body.recipient,out.recipient);
 assert.notEqual(body.owner,body.recipient);
 assert.equal(body.verified,true);
 const serialized=JSON.stringify(out);
 assert.equal(/"(?:material|factor|blindedGlobal|seed|secret|share|plaintext|synthetic|salt|jwe|proof|envelopes|ids|pins)"\s*:/.test(serialized),false);
 assert.equal(/[a-f0-9]{64}/.test(serialized),false);
 for(const k of ['work','manifest','cipherDigest','artifactDigest','commitment','challenge']){
  assert.match(body[k],/^[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(body[k],'base64url').toString('base64url'),body[k]);
 }
 assert.equal(Buffer.from(sig,'base64url').length,64);
 assert.equal(Buffer.from(sig,'base64url').toString('base64url'),sig);
 const key=createPublicKey({key:Buffer.from(out.recipient,'base64url'),format:'der',type:'spki'});
 assert.equal(key.asymmetricKeyType,'ed25519');
 const valid=b=>verify(null,Buffer.from(canonical([domain,'receipt',b])),key,Buffer.from(sig,'base64url'));
 assert.ok(valid(body));assert.equal(valid({...body,verified:false}),false);
 assert.equal(valid({...body,work:body.manifest}),false);
 for(const k of ['commitment','artifactDigest','challenge','cipherDigest','owner','recipient']){
  assert.equal(valid({...body,[k]:body[k]+'A'}),false);
 }
 const owner=createPublicKey({key:Buffer.from(body.owner,'base64url'),format:'der',type:'spki'});
 assert.equal(owner.asymmetricKeyType,'ed25519');
 assert.equal(verify(null,Buffer.from(canonical([domain,'receipt',body])),owner,Buffer.from(sig,'base64url')),false);
});

const failures={
 'corrupt-jwe':'delivery','wrong-key':'delivery','wrong-role':'delivery',
 'wrong-context':'delivery','altered-proof':'delivery','duplicate':'duplicate',
 'forged-owner':'authorization','swapped-proof':'receive','wrong-share':'delivery','replay':'replay',
 'bad-pin':'pin','malformed-envelope':'issue',
 'swapped-setup':'provision','corrupt-setup':'provision','forged-setup':'provision',
 'malformed-enrollment':'enrollment','enrollment-replay':'enrollment-replay',
 'wrong-setup-factor':'provision','wrong-receipt':'finalization',
 'owner-replay':'owner-replay','before-final':'before-final'
};
for(const [mode,phase] of Object.entries(failures)){
 test('rejects '+mode+' during '+phase,{timeout:180000},async()=>{
  await assert.rejects(run(mode),{message:'relay rejected at '+phase});
 });
}
test('only the enumerated synthetic modes are accepted',async()=>{
 assert.deepEqual([...variants].sort(),['valid',...Object.keys(failures)].sort());
 await assert.rejects(run('unknown'));
 await assert.rejects(run(()=>true));
});
