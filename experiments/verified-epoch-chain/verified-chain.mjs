import * as pep from '@nolai/libpep-wasm';
import {committee,publicHex,sha256} from '../durable-epoch-checkpoint/epoch.mjs';
import {conformance,reconstruct,verifyActualShare} from '../verified-recipient-shares/recipient.mjs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createPublicKey,sign,verify,randomBytes} from 'node:crypto';
import {readSync,realpathSync} from 'node:fs';
import {relative} from 'node:path';

const MAX=1048576,LIMIT=3,J=JSON.stringify;
function check(x){if(!x)throw Error('invalid verified chain')}
function bounded(x,n){check(typeof x==='string'&&x.length>0&&Buffer.byteLength(x)<=n);return x}
function parse(s,n=MAX){const x=JSON.parse(bounded(s,n));check(J(x)===s);return x}
function shape(x,keys){
 check(x!==null&&typeof x==='object'&&!Array.isArray(x));
 const names=keys.split(' ');
 check(Object.keys(x).length===names.length&&names.every(k=>Object.hasOwn(x,k)));
}
function hex(x,n=64){check(typeof x==='string'&&x.length===n&&/^[0-9a-f]+$/.test(x));return x}
function label(x){check(typeof x==='string'&&/^[A-Za-z0-9._-]{1,64}$/.test(x));return x}
function array(x,n){check(Array.isArray(x)&&x.length===n);return x}
function hash(tag,x){return sha256(J([`petit-lapin/verified-chain/v1/${tag}`,x]))}
function freeze(x){if(x&&typeof x==='object'){for(const v of Object.values(x))freeze(v);Object.freeze(x)}return x}
function cipher(x){const c=pep.LongEncryptedAttribute.deserialize(bounded(x,65536));check(c.serialize()===x);return c}
function enc(x){return new pep.EncryptionContext(label(x))}
function random(){return randomBytes(32).toString('hex')}
function contextName(m,i,nonce){return `pl-${i}-${hash('context',[m.deployment,m.workId,m.commitment,i,nonce]).slice(0,32)}-${nonce}`}
function point(x){hex(x);check(x!=='0'.repeat(64)&&pep.GroupElement.fromHex(x).toHex()===x);return x}
function signingKey(x){
 hex(x,88);check(x.startsWith('302a300506032b6570032100'));
 const key=createPublicKey({key:Buffer.from(x,'hex'),format:'der',type:'spki'});
 check(key.asymmetricKeyType==='ed25519'&&key.export({format:'der',type:'spki'}).toString('hex')===x);
 return x;
}
function statement(s,blind){
 shape(s,'pin pointHex proof');point(s.pointHex);
 const pin=parse(s.pin,8192);
 if(typeof pin!=='string')shape(pin,'commitment');
 const pinned=typeof pin==='string'?pin:pin.commitment;
 check(point(pinned)===s.pointHex);
 check(s.pin===J(typeof pin==='string'?s.pointHex:{commitment:s.pointHex}));
 const proof=pep.SessionKeyShareProof.fromJSON(bounded(s.proof,16384));
 check(proof.toJSON()===s.proof);
 point(parse(blind,8192));
 const commitment=pep.BlindingCommitment.fromJSON(blind);
 check(commitment.toJSON()===blind);
 check(proof.verify(commitment,pep.GroupElement.fromHex(s.pointHex))===true);
}
function manifest(m){
 shape(m,'deployment workId owner agent commitment contexts representation roles publicKeys voters initial');
 label(m.deployment);label(m.workId);hex(m.commitment);
 check(m.representation==='string'||m.representation==='object');
 for(const k of [m.owner,m.agent])signingKey(k);
 array(m.contexts,4).forEach((c,i)=>{label(c);check(c===contextName(m,i,hex(c.slice(-24),24)))});
 check(new Set(m.contexts).size===4);
 array(m.publicKeys,4).forEach(point);check(new Set(m.publicKeys).size===4);
 const pins=new Set(),points=new Set();
 array(m.roles,2).forEach((r,j)=>{
  shape(r,'id blind statements');check(r.id===`proxy-${j}`);
  array(r.statements,4).forEach(s=>{
   statement(s,r.blind);
   check(typeof parse(s.pin,8192)===m.representation);
   pins.add(s.pin);points.add(s.pointHex);
  });
 });
 check(m.roles[0].blind!==m.roles[1].blind&&pins.size===8&&points.size===8);
 array(m.voters,4).forEach(v=>{shape(v,'id key');label(v.id);signingKey(v.key)});
 check(new Set(m.voters.map(v=>v.id)).size===4);
 check(new Set([m.owner,m.agent,...m.voters.map(v=>v.key)]).size===6);
 cipher(m.initial);return freeze(m);
}
export function anchorOf(s){return hash('manifest',manifest(parse(s,262144)))}
function durable(m,anchor){return committee({deployment:m.deployment,workId:m.workId,owner:m.owner,seed:m.commitment,genesis:anchor,voters:m.voters})}
function tipValue(t){shape(t,'epoch digest');check(Number.isSafeInteger(t.epoch)&&t.epoch>=0&&t.epoch<=LIMIT);hex(t.digest);return t}
function authShape(a){
 shape(a,'proposal ownerSignature');hex(a.ownerSignature,128);
 shape(a.proposal,'config deployment workId epoch previous commitment ciphertext evidence');
 for(const k of ['previous','commitment','ciphertext','evidence'])hex(a.proposal[k]);
}
function certShape(c){
 shape(c,'authorization votes');authShape(c.authorization);
 array(c.votes,3).forEach(v=>{shape(v,'id signature');label(v.id);hex(v.signature,128)});
}
function endpoint(s){return {pin:s.pin,pointHex:s.pointHex}}
function apply(m,i,j,c,p){
 const r=m.roles[j],a=r.statements[i],b=r.statements[i+1];
 statement(a,r.blind);statement(b,r.blind);
 const out=reconstruct(bounded(c,65536),bounded(p,65536),{source:endpoint(a),recipient:endpoint(b)},m.representation);
 cipher(out);return out;
}
function scalar(seed,context){return pep.makeAttributeRekeyFactor(new pep.RekeyingSecret(new Uint8Array(Buffer.from(hex(seed),'utf8'))),enc(context)).scalar()}
function worker(){
 const buf=Buffer.alloc(131073);let used=0;
 while(used<buf.length){const n=readSync(0,buf,used,buf.length-used,null);if(!n)break;used+=n}
 check(used<=131072);
 const x=parse(new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,used)),131072);
 shape(x,'rekey from to cipher');hex(x.rekey);label(x.from);label(x.to);check(x.from!==x.to);cipher(x.cipher);
 const parts=x.cipher.split('|');check(parts.length>0&&parts.length<=1024);
 const proof=pep.VerifiableRekey2Batch.newProof(parts.map(v=>pep.ElGamal.fromBase64(v)),scalar(x.rekey,x.from),scalar(x.rekey,x.to));
 process.stdout.write(bounded(proof.toJSON(),65536));
}
function request(rekey,from,to,c){
 const input=bounded(J({rekey:hex(rekey),from,to,cipher:c}),131072);
 const r=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--proof-worker'],{input,encoding:'utf8',windowsHide:true,env:{},shell:false,timeout:15000,maxBuffer:65536});
 check(!r.error&&r.status===0&&r.signal===null);return bounded(r.stdout,65536);
}
function evidence(m,t,c,proofs){
 const i=t.epoch;check(i<LIMIT);array(proofs,2).forEach(p=>bounded(p,65536));
 return {deployment:m.deployment,workId:m.workId,commitment:m.commitment,epoch:i+1,previous:t.digest,from:m.contexts[i],to:m.contexts[i+1],input:c,proofs};
}
function replay(m,t,c,e){
 shape(e,'deployment workId commitment epoch previous from to input proofs');
 check(J(e)===J(evidence(m,t,c,e.proofs)));
 for(let j=0;j<2;j++)c=apply(m,t.epoch,j,c,e.proofs[j]);
 return c;
}
function matches(m,t,a,e,c){
 authShape(a);const p=a.proposal;
 check(p.deployment===m.deployment&&p.workId===m.workId&&p.commitment===m.commitment&&p.epoch===t.epoch+1&&p.previous===t.digest);
 check(p.ciphertext===hash('cipher',c)&&p.evidence===hash('evidence',e));
}
export function chain(manifestJSON,expectedAnchor){
 const m=manifest(parse(manifestJSON,262144));check(hash('manifest',m)===hex(expectedAnchor));
 const d=durable(m,expectedAnchor);
 function walk(historyJSON,expectedJSON){
  const h=parse(historyJSON),expected=tipValue(parse(expectedJSON,256));
  check(Array.isArray(h)&&h.length<=LIMIT&&h.length===expected.epoch);
  let tip={epoch:0,digest:expectedAnchor},c=m.initial;const certs=[];
  for(const row of h){
   shape(row,'evidence certificate');certShape(row.certificate);
   c=replay(m,tip,c,row.evidence);
   matches(m,tip,row.certificate.authorization,row.evidence,c);
   const digest=hex(d.verifyCertificate(row.certificate));
   tip={epoch:tip.epoch+1,digest};certs.push(row.certificate);
  }
  check(tip.epoch===expected.epoch&&tip.digest===expected.digest);d.history(certs,expected);
  return {tip,c,certs};
 }
 function candidate(history,expected,evidenceJSON){
  const state=walk(history,expected),e=parse(evidenceJSON,262144);
  return {...state,e,out:replay(m,state.tip,state.c,e)};
 }
 return Object.freeze({
  genesis:J({epoch:0,digest:expectedAnchor}),
  verify(history,expected){const {tip,c}=walk(history,expected);return J({tip,cipher:c})},
  transform(history,expected,rolesJSON){
   const {tip,c}=walk(history,expected),roles=array(parse(rolesJSON,4096),2),i=tip.epoch;check(i<LIMIT);
   roles.forEach((r,j)=>{shape(r,'id rekey');check(r.id===m.roles[j].id);hex(r.rekey)});
   check(roles[0].rekey!==roles[1].rekey);
   let current=c;const proofs=[];
   for(let j=0;j<2;j++){
    const p=request(roles[j].rekey,m.contexts[i],m.contexts[i+1],current);
    current=apply(m,i,j,current,p);proofs.push(p);
   }
   return bounded(J(evidence(m,tip,c,proofs)),262144);
  },
  authorize(ownerPrivate,history,expected,evidenceJSON){
   const {tip,e,out}=candidate(history,expected,evidenceJSON);
   const a=d.authorize(ownerPrivate,tip,hash('cipher',out),hash('evidence',e));matches(m,tip,a,e,out);return J(a);
  },
  replica(file,id,key,mode){
   bounded(file,1024);label(id);check(mode==='init'||mode==='reopen');
   const r=d.replica(file,id,key,mode);
   return Object.freeze({
    vote(authorizationJSON,history,expected,evidenceJSON){
     const a=parse(authorizationJSON,8192),{tip,certs,e,out}=candidate(history,expected,evidenceJSON);
     matches(m,tip,a,e,out);return J(r.vote(a,certs,tip));
    },
    observe(history,expected){const {tip,certs}=walk(history,expected);r.observe(certs,tip)},
    close(){r.close()}
   });
  },
  append(history,expected,evidenceJSON,certificateJSON){
   const {tip,e,out}=candidate(history,expected,evidenceJSON),certificate=parse(certificateJSON,16384);
   certShape(certificate);matches(m,tip,certificate.authorization,e,out);
   const next={epoch:tip.epoch+1,digest:hex(d.verifyCertificate(certificate))};
   const rows=parse(history);rows.push({evidence:e,certificate});const result=J(rows);
   walk(result,J(next));return J({history:result,tip:J(next)});
  }
 });
}
function message(workId,text,salt){return Buffer.from(J(['petit-lapin/work/v1',workId,text,salt]))}
function session(blinded,values){
 return pep.makeAttributeSessionKey(pep.BlindedAttributeGlobalSecretKey.fromHex(hex(blinded)),values.map(v=>pep.AttributeSessionKeyShare.fromHex(hex(v))));
}
function publicPoint(blinded,values){return point(session(blinded,values).public[0].toHex())}
function checkedValues(m,i,delivery){
 shape(delivery,'epoch context shares');check(delivery.epoch===i&&delivery.context===m.contexts[i]);
 return array(delivery.shares,2).map((v,j)=>{
  shape(v,'id value');const r=m.roles[j],s=r.statements[i];check(v.id===r.id);
  statement(s,r.blind);hex(v.value);
  verifyActualShare(v.value,s.proof,r.blind,s.pointHex);return v.value;
 });
}
export function openFinal(manifestJSON,anchor,history,expected,deliveryJSON,blindedHex,agentPublic){
 const g=chain(manifestJSON,anchor),state=parse(g.verify(history,expected));check(state.tip.epoch===LIMIT);
 const m=parse(manifestJSON,262144);check(publicHex(agentPublic)===m.agent);
 const values=checkedValues(m,LIMIT,parse(deliveryJSON,4096));
 check(publicPoint(blindedHex,values)===m.publicKeys[LIMIT]);
 const raw=pep.decryptLongAttribute(cipher(state.cipher),session(blindedHex,values).secret).toStringPadded();
 const a=parse(raw,2048);shape(a,'text salt signature');hex(a.salt);hex(a.signature,128);
 check(typeof a.text==='string'&&/^[\x20-\x7e]{1,256}$/.test(a.text));
 check(hash('work',[m.workId,a.text,a.salt])===m.commitment);
 check(verify(null,message(m.workId,a.text,a.salt),agentPublic,Buffer.from(a.signature,'hex')));return raw;
}
// Private synthetic setup only. Each delivery contains values for one context.
export function synthetic(deployment,workId,text,ownerPublic,agentPrivate,votersJSON){
 label(deployment);label(workId);check(typeof text==='string'&&/^[\x20-\x7e]{1,256}$/.test(text));
 const voters=parse(votersJSON,4096),salt=random(),msg=message(workId,text,salt);
 const artifact={text,salt,signature:sign(null,msg,agentPrivate).toString('hex')};
 const commitment=hash('work',[workId,text,salt]);
 const [,blinded,factors]=pep.makeDistributedAttributeGlobalKeys(2),blindedHex=blinded.toHex();
 const secrets=factors.map((f,j)=>({id:`proxy-${j}`,pseudo:random(),rekey:random(),factor:f.toHex()}));
 const contexts=Array.from({length:4},(_,i)=>contextName({deployment,workId,commitment},i,random().slice(0,24)));
 const roles=secrets.map(s=>({id:s.id,blind:new pep.BlindingCommitment(pep.ScalarNonZero.fromHex(s.factor)).toJSON(),statements:[]}));
 const publicKeys=[],deliveries=[];let representation;
 for(let i=0;i<4;i++){
  const context=contexts[i];
  const shares=secrets.map((s,j)=>{
   const pin=conformance(s.rekey,context);
   check(pin.representation==='string'||pin.representation==='object');
   representation??=pin.representation;check(representation===pin.representation);
   const t=new pep.DistributedTranscryptor(s.pseudo,s.rekey,pep.BlindingFactor.fromHex(s.factor));
   const [share,proof]=t.attributeSessionKeyShareWithProof(enc(context));
   const value=share.toHex(),entry={pin:pin.pin,pointHex:pin.pointHex,proof:proof.toJSON()};
   roles[j].statements.push(entry);return {id:s.id,value};
  });
  const delivery={epoch:i,context,shares};
  const values=checkedValues({roles,contexts},i,delivery);
  publicKeys.push(publicPoint(blindedHex,values));deliveries.push(J(delivery));
 }
 const sourceValues=checkedValues({roles,contexts},0,parse(deliveries[0],4096));
 check(publicPoint(blindedHex,sourceValues)===publicKeys[0]);
 const initial=bounded(pep.encryptLongAttribute(pep.LongAttribute.fromStringPadded(J(artifact)),session(blindedHex,sourceValues).public).serialize(),65536);
 const m=manifest({deployment,workId,owner:publicHex(ownerPublic),agent:publicHex(createPublicKey(agentPrivate)),commitment,contexts,representation,roles,publicKeys,voters,initial});
 const manifestJSON=J(m),anchor=anchorOf(manifestJSON);
 const rolesJSON=J(secrets.map(({id,rekey})=>({id,rekey})));
 return Object.freeze({manifestJSON,anchor,rolesJSON,blindedHex,artifactJSON:J(artifact),
  delivery(epoch){check(Number.isSafeInteger(epoch)&&epoch>=0&&epoch<=LIMIT);return deliveries[epoch]}
 });
}
if(process.argv.length===3&&process.argv[2]==='--proof-worker'&&relative(realpathSync.native(process.argv[1]),realpathSync.native(fileURLToPath(import.meta.url)))===''){
 try{worker()}catch{process.exitCode=1}
}
