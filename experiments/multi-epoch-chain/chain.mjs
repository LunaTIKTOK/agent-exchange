import * as pep from '@nolai/libpep-wasm';
import {committee,publicHex,sha256} from '../durable-epoch-checkpoint/epoch.mjs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createPublicKey,sign,verify,randomBytes} from 'node:crypto';
import {readFileSync,realpathSync} from 'node:fs';
import {relative} from 'node:path';

const MAX=1048576, LIMIT=3;
const fail=()=>{throw Error('invalid chain')};
const check=x=>{if(!x)fail()};
const json=JSON.stringify;
function parse(s,n=MAX){
 check(typeof s==='string'&&Buffer.byteLength(s)<=n);
 const x=JSON.parse(s);check(json(x)===s);return x;
}
function shape(x,keys){
 check(x!==null&&typeof x==='object'&&!Array.isArray(x));
 const names=keys.split(' ');
 check(Object.keys(x).length===names.length&&names.every(k=>Object.hasOwn(x,k)));
}
function hex(x,n){check(typeof x==='string'&&x.length===n&&/^[0-9a-f]+$/.test(x));return x}
function label(x){check(typeof x==='string'&&/^[A-Za-z0-9._-]{1,64}$/.test(x));return x}
function array(x,n){check(Array.isArray(x)&&x.length===n);return x}
function hash(tag,x){return sha256(json([`petit-lapin/chain/v1/${tag}`,x]))}
function freeze(x){if(x&&typeof x==='object'){for(const v of Object.values(x))freeze(v);Object.freeze(x)}return x}
function bounded(x,n){check(typeof x==='string'&&x.length>0&&Buffer.byteLength(x)<=n);return x}
function wire(x){return bounded(x,65536)}
function cipher(x){const c=pep.LongEncryptedAttribute.deserialize(wire(x));check(wire(c.serialize())===x);return c}
function enc(x){return new pep.EncryptionContext(label(x))}
function proofValue(x){
 const p=pep.LongAttributeRekeyProof.fromJSON(bounded(x,65536));check(bounded(p.toJSON(),65536)===x);return p;
}
function pinValue(x){
 const p=pep.VerifiableRekeyCommitment.fromJSON(bounded(x,8192));check(bounded(p.toJSON(),8192)===x);return p;
}
function secrets(s){
 shape(s,'pseudo rekey factor');hex(s.pseudo,64);hex(s.rekey,64);
 check(typeof s.factor==='string'&&s.factor.length<=256&&/^[0-9a-f]+$/.test(s.factor));
 return [s.pseudo,s.rekey];
}
function trans(s,distributed=false){
 const [a,b]=secrets(s);
 return distributed?new pep.DistributedTranscryptor(a,b,pep.BlindingFactor.fromHex(s.factor)):new pep.Transcryptor(a,b);
}
function apply(c,p,k){
 const out=new pep.Verifier().verifyLongAttributeRekey(cipher(c),proofValue(p),pinValue(k));
 check(out);return wire(out.serialize());
}
function worker(){
 const raw=readFileSync(0,'utf8');const x=parse(raw,131072);
 shape(x,'role from to cipher');check(x.from!==x.to);
 shape(x.role,'pseudo rekey');
 const t=new pep.Transcryptor(hex(x.role.pseudo,64),hex(x.role.rekey,64));
 const p=t.verifiableLongAttributeRekey(cipher(x.cipher),t.attributeRekeyInfo(enc(x.from),enc(x.to))).toJSON();
 process.stdout.write(bounded(p,65536));
}
function request(role,from,to,c){
 const [pseudo,rekey]=secrets(role);
 const input=json({role:{pseudo,rekey},from,to,cipher:c});check(Buffer.byteLength(input)<=131072);
 const r=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--proof-worker'],{input,encoding:'utf8',windowsHide:true,env:{},shell:false,timeout:15000,maxBuffer:65536});
 check(!r.error&&r.status===0&&r.signal===null);return bounded(r.stdout,65536);
}
function contextName(m,i,nonce){
 return `pl-${i}-${hash('context',[m.deployment,m.workId,m.commitment,i,nonce]).slice(0,32)}-${nonce}`;
}
function manifest(m){
 shape(m,'deployment workId owner agent commitment contexts pins voters initial');
 label(m.deployment);label(m.workId);hex(m.commitment,64);
 for(const k of [m.owner,m.agent]){check(typeof k==='string'&&k.length<=256);hex(k,k.length)}
 array(m.contexts,4).forEach((x,i)=>{label(x);const nonce=hex(x.slice(-24),24);check(x===contextName(m,i,nonce))});
 check(new Set(m.contexts).size===4);
 array(m.pins,3).forEach(pair=>{array(pair,2).forEach(pinValue);check(json(pair[0])!==json(pair[1]))});
 check(new Set(m.pins.flat().map(x=>json(x))).size===6);
 array(m.voters,4).forEach(v=>{shape(v,'id key');label(v.id);check(typeof v.key==='string'&&v.key.length<=256);hex(v.key,v.key.length)});
 check(new Set(m.voters.map(v=>v.id)).size===4);
 check(new Set([m.owner,m.agent,...m.voters.map(v=>v.key)]).size===6);
 cipher(m.initial);return freeze(m);
}
export function anchorOf(manifestJSON){return hash('manifest',manifest(parse(manifestJSON,131072)))}
function durable(m,anchor){return committee({deployment:m.deployment,workId:m.workId,owner:m.owner,seed:m.commitment,genesis:anchor,voters:m.voters})}
function tipValue(x){shape(x,'epoch digest');check(Number.isSafeInteger(x.epoch)&&x.epoch>=0&&x.epoch<=LIMIT);hex(x.digest,64);return x}
function authShape(a){
 shape(a,'proposal ownerSignature');hex(a.ownerSignature,128);
 shape(a.proposal,'config deployment workId epoch previous commitment ciphertext evidence');
 for(const k of ['previous','commitment','ciphertext','evidence'])hex(a.proposal[k],64);
}
function certShape(c){
 shape(c,'authorization votes');authShape(c.authorization);
 array(c.votes,3).forEach(v=>{shape(v,'id signature');label(v.id);hex(v.signature,128)});
}
function evidence(m,tip,c,proofs){
 const i=tip.epoch;check(i<LIMIT);array(proofs,2);
 return {epoch:i+1,previous:tip.digest,workId:m.workId,commitment:m.commitment,from:m.contexts[i],to:m.contexts[i+1],input:hash('cipher',c),proofs};
}
function reconstruct(m,tip,c,e){
 shape(e,'epoch previous workId commitment from to input proofs');
 check(json(e)===json(evidence(m,tip,c,e.proofs)));
 for(let j=0;j<2;j++)c=apply(c,e.proofs[j],m.pins[tip.epoch][j]);
 return c;
}
function matches(m,tip,a,e,c){
 authShape(a);const p=a.proposal;
 check(p.deployment===m.deployment&&p.workId===m.workId&&p.commitment===m.commitment&&p.epoch===tip.epoch+1&&p.previous===tip.digest);
 check(p.ciphertext===hash('cipher',c)&&p.evidence===hash('evidence',e));
}
export function chain(manifestJSON,expectedAnchor){
 const m=manifest(parse(manifestJSON,131072));hex(expectedAnchor,64);check(hash('manifest',m)===expectedAnchor);
 const d=durable(m,expectedAnchor);
 function walk(historyJSON,expectedJSON){
  const h=parse(historyJSON),expected=tipValue(parse(expectedJSON,256));
  check(Array.isArray(h)&&h.length<=LIMIT&&h.length===expected.epoch);
  let tip={epoch:0,digest:expectedAnchor},c=m.initial;const certs=[];
  for(const row of h){
   shape(row,'evidence certificate');certShape(row.certificate);
   c=reconstruct(m,tip,c,row.evidence);
   matches(m,tip,row.certificate.authorization,row.evidence,c);
   const digest=d.verifyCertificate(row.certificate);hex(digest,64);
   tip={epoch:tip.epoch+1,digest};certs.push(row.certificate);
  }
  check(tip.epoch===expected.epoch&&tip.digest===expected.digest);d.history(certs,expected);
  return {tip,c,certs};
 }
 function candidate(history,expected,evidenceJSON){
  const state=walk(history,expected),e=parse(evidenceJSON,196608);
  const c=reconstruct(m,state.tip,state.c,e);return {...state,e,out:c};
 }
 return Object.freeze({
  genesis:json({epoch:0,digest:expectedAnchor}),
  verify(history,expected){const {tip,c}=walk(history,expected);return json({tip,cipher:c})},
  transform(history,expected,rolesJSON){
   const {tip,c}=walk(history,expected),roles=array(parse(rolesJSON,4096),2),i=tip.epoch;check(i<LIMIT);
   roles.forEach(secrets);
   check(new Set(roles.flatMap(s=>[s.pseudo,s.rekey])).size===4&&roles[0].factor!==roles[1].factor);
   let current=c;const proofs=[];
   for(let j=0;j<2;j++){
    const p=request(roles[j],m.contexts[i],m.contexts[i+1],current);
    current=apply(current,p,m.pins[i][j]);proofs.push(p);
   }
   return bounded(json(evidence(m,tip,c,proofs)),196608);
  },
  authorize(ownerPrivate,history,expected,evidenceJSON){
   const {tip,e,out}=candidate(history,expected,evidenceJSON);
   const a=d.authorize(ownerPrivate,tip,hash('cipher',out),hash('evidence',e));matches(m,tip,a,e,out);return json(a);
  },
  replica(file,id,key,mode){
   check(typeof file==='string'&&file.length>0&&file.length<=1024);label(id);check(mode==='init'||mode==='reopen');
   const r=d.replica(file,id,key,mode);
   return Object.freeze({
    vote(authorizationJSON,history,expected,evidenceJSON){
     const a=parse(authorizationJSON,8192);const {tip,certs,e,out}=candidate(history,expected,evidenceJSON);
     matches(m,tip,a,e,out);return json(r.vote(a,certs,tip));
    },
    observe(history,expected){const {tip,certs}=walk(history,expected);r.observe(certs,tip)},
    close(){r.close()}
   });
  },
  append(history,expected,evidenceJSON,certificateJSON){
   const {tip,e,out}=candidate(history,expected,evidenceJSON),certificate=parse(certificateJSON,16384);
   certShape(certificate);matches(m,tip,certificate.authorization,e,out);
   const next={epoch:tip.epoch+1,digest:d.verifyCertificate(certificate)};
   const rows=parse(history);rows.push({evidence:e,certificate});const result=json(rows);
   walk(result,json(next));return json({history:result,tip:json(next)});
  }
 });
}
function message(workId,text,salt){return Buffer.from(json(['petit-lapin/work/v1',workId,text,salt]))}
function session(blinded,roles,context){
 const shares=roles.map(s=>trans(s,true).attributeSessionKeyShare(enc(context)).toHex());
 return pep.makeAttributeSessionKey(pep.BlindedAttributeGlobalSecretKey.fromHex(blinded),shares.map(s=>pep.AttributeSessionKeyShare.fromHex(s)));
}
function random(){return randomBytes(32).toString('hex')}
// Trusted synthetic fixture. Keep this API outside the verifier trust boundary.
export function synthetic(deployment,workId,text,ownerPublic,agentPrivate,votersJSON){
 label(deployment);label(workId);check(typeof text==='string'&&/^[\x20-\x7e]{1,256}$/.test(text));
 const voters=parse(votersJSON,4096),salt=random(),msg=message(workId,text,salt);
 const artifact={text,salt,signature:sign(null,msg,agentPrivate).toString('hex')};
 const commitment=hash('work',[workId,text,salt]);
 const [,blinded,factors]=pep.makeDistributedAttributeGlobalKeys(2),blindedHex=blinded.toHex();
 const roles=factors.map(f=>({pseudo:random(),rekey:random(),factor:f.toHex()}));
 const contexts=Array.from({length:4},(_,i)=>contextName({deployment,workId,commitment},i,random().slice(0,24)));
 const pins=contexts.slice(1).map((to,i)=>roles.map(s=>{
  const pin=trans(s).attributeRekeyCommitment(enc(contexts[i]),enc(to)).toJSON();
  check(bounded(pin,8192)===bounded(trans(s,true).attributeRekeyCommitment(enc(contexts[i]),enc(to)).toJSON(),8192));return pin;
 }));
 const source=session(blindedHex,roles,contexts[0]);
 const initial=wire(pep.encryptLongAttribute(pep.LongAttribute.fromStringPadded(json(artifact)),source.public).serialize());
 const m=manifest({deployment,workId,owner:publicHex(ownerPublic),agent:publicHex(createPublicKey(agentPrivate)),commitment,contexts,pins,voters,initial});
 const manifestJSON=json(m),anchor=anchorOf(manifestJSON),rolesJSON=json(roles);
 return Object.freeze({manifestJSON,anchor,rolesJSON,artifactJSON:json(artifact),
  open(history,expected){
   const state=parse(chain(manifestJSON,anchor).verify(history,expected));check(state.tip.epoch===LIMIT);
   const target=session(blindedHex,roles,contexts[LIMIT]);
   const raw=pep.decryptLongAttribute(cipher(state.cipher),target.secret).toStringPadded();
   const a=parse(raw,2048);shape(a,'text salt signature');hex(a.salt,64);hex(a.signature,128);
   check(typeof a.text==='string'&&/^[\x20-\x7e]{1,256}$/.test(a.text));
   check(hash('work',[m.workId,a.text,a.salt])===m.commitment);
   const agent=createPublicKey(agentPrivate);check(publicHex(agent)===m.agent);
   check(verify(null,message(m.workId,a.text,a.salt),agent,Buffer.from(a.signature,'hex')));return raw;
  }
 });
}
if(process.argv.length===3&&process.argv[2]==='--proof-worker'&&relative(realpathSync.native(process.argv[1]),realpathSync.native(fileURLToPath(import.meta.url)))===''){
 try{worker()}catch{process.exitCode=1}
}
