// SPDX-License-Identifier: MIT
import * as pep from '@nolai/libpep-wasm';
import {generateKeyPair,exportJWK,importJWK,CompactEncrypt,compactDecrypt,errors as joseErrors} from 'jose';
import {generateKeyPairSync,createPublicKey,randomBytes,createHash,sign,verify} from 'node:crypto';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {normalize} from 'node:path';
import * as nodePath from 'node:path';
import {realpathSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {committee,publicHex,sha256} from '../durable-epoch-checkpoint/epoch.mjs';
import {TextDecoder} from 'node:util';
import {conformance,reconstruct,verifyActualShare} from '../verified-recipient-shares/recipient.mjs';

const D='astra.certified-key-release.v1', R=['source','target','p0','p1'], E=R.slice(0,2), P=R.slice(2);
const V=['v0','v1','v2','v3'], ALL=['owner','setup',...R,...V];
const DEPLOYMENT='astra-certified-key-release-local-v1';
const MAX=524288, LIMIT=14, TIME=30000;
const path=realpathSync.native(fileURLToPath(import.meta.url));
function sameFile(s){try{const norm=v=>{const p=normalize(realpathSync.native(v));return process.platform==='win32'?p.toLowerCase():p;};return norm(s)===norm(path);}catch{return false;}}
const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
function utf8(b){check(b.length<=MAX);const s=decoder.decode(b);check(!s.startsWith('\uFEFF'));return s;}
export const variants=Object.freeze(['valid','corrupt-jwe','wrong-key','wrong-role','wrong-context','altered-proof','duplicate','forged-owner','swapped-proof','wrong-share','replay','bad-pin','malformed-envelope','swapped-setup','corrupt-setup','forged-setup','malformed-enrollment','enrollment-replay','wrong-setup-factor','wrong-receipt','owner-replay','before-final','missing-votes','duplicate-votes','unknown-vote','corrupted-signature','false-evidence','certificate-substitution','artifact-substitution','step-substitution','unauthorized-receive','transition-replay','validator-base','validator-registration','validator-authorization','validator-replay','early-target-issue','uncertified-target-issue','missing-target-share','duplicate-release','wrong-certificate-tip','foreign-target-certificate','wrong-target-share','missing-release-authorization','alternate-certificate','duplicate-target-share','release-replay']);
class Rejection extends Error{constructor(reason='invalid'){super('rejected');this.reason=reason;}}
const reasons=new Set(['invalid','transform-required','certificate-required','certificate-invalid','release-used','release-required','tip-mismatch','share-invalid','key-incomplete','input-mismatch','authorization-used','duplicate-share']);
function check(v,reason='invalid'){if(!v)throw new Rejection(reason);}
const certificateErrors=new Set(['invalid object shape','invalid owner signature','need exactly three votes','unknown or duplicate voter','invalid vote','skipped epoch or wrong predecessor','stale or mismatched checkpoint','history omits or conflicts with durable high-water checkpoint']);
const shareErrors=new Set(['invalid string','invalid canonical hex','identity group point','invalid group point','object required','unexpected fields or field order','noncanonical or duplicate JSON','noncanonical share proof','invalid share','noncanonical share','noncanonical blinding commitment','actual share verification failed']);
function knownError(err,messages){return err instanceof Error&&Object.getPrototypeOf(err)===Error.prototype&&messages.has(err.message);}
function checkedShare(value,proof,blind,pointHex){
 try{JSON.parse(proof);}catch(err){if(err instanceof SyntaxError)throw new Rejection('share-invalid');throw err;}
 try{verifyActualShare(value,proof,blind,pointHex);}catch(err){
  if(knownError(err,shareErrors))throw new Rejection('share-invalid');
  throw err;
 }
}
async function decryptEnvelope(jwe,key){
 try{return await compactDecrypt(jwe,key,{keyManagementAlgorithms:['ECDH-ES'],contentEncryptionAlgorithms:['A256GCM']});}
 catch(err){if(err instanceof joseErrors.JWEDecryptionFailed||err instanceof joseErrors.JWEInvalid)throw new Rejection('invalid');throw err;}
}
class Diagnostic extends Error{constructor(kind,reason){super('relay failure');this.kind=kind;this.reason=reason;}}
function diagnostic(kind,reason='invalid'){return new Diagnostic(kind,reason);}
function shape(o,keys){check(o!==null&&typeof o==='object'&&Object.getPrototypeOf(o)===Object.prototype);const expected=keys.split(' '),actual=Reflect.ownKeys(o);check(actual.length===expected.length&&expected.every(k=>Object.hasOwn(o,k)&&Object.prototype.propertyIsEnumerable.call(o,k)));return o;}
function str(v,n=65536){check(typeof v==='string'&&v.length>0&&v.length<=n);return v;}
function canon(v){
 let count=0;
 function encode(x,depth){
  check(depth<=32&&++count<=16384);
  if(Array.isArray(x)){check(x.length<=4096);return '['+Array.from(x,y=>encode(y,depth+1)).join(',')+']';}
  if(x!==null&&typeof x==='object'){
   check(Object.getPrototypeOf(x)===Object.prototype);const keys=Object.keys(x);check(keys.length<=256);
   return '{'+keys.sort().map(k=>{check(k.isWellFormed());return JSON.stringify(k)+':'+encode(x[k],depth+1);}).join(',')+'}';
  }
  check(x===null||typeof x==='boolean'||(typeof x==='string'&&x.length<=MAX&&x.isWellFormed())||(Number.isSafeInteger(x)&&!Object.is(x,-0)));
  return JSON.stringify(x);
 }
 const s=encode(v,0);check(Buffer.byteLength(s)<=MAX);return s;
}
function parse(s,n=MAX){str(s,n);check(Buffer.byteLength(s)<=n);const v=JSON.parse(s);check(canon(v)===s);return v;}
function eq(a,b){check(canon(a)===canon(b));}
const bytes=v=>Buffer.from(canon(v));
const hash=v=>createHash('sha256').update(bytes(v)).digest('base64url');
const rand=()=>randomBytes(32).toString('base64url');
function b64(s,n){str(s,MAX);check(/^[A-Za-z0-9_-]+$/.test(s));const b=Buffer.from(s,'base64url');check(b.toString('base64url')===s&&(!n||b.length===n));return b;}
function hex(s){check(typeof s==='string'&&s.length===64&&/^[a-f0-9]{64}$/.test(s));return s;}
function nonidentity(s){hex(s);check(s!=='0'.repeat(64));return s;}
function canonicalPoint(s){nonidentity(s);eq(pep.GroupElement.fromHex(s).toHex(),s);return s;}
function ed(){const k=generateKeyPairSync('ed25519');return {secret:k.privateKey,pub:k.publicKey.export({type:'spki',format:'der'}).toString('base64url')};}
function pub(s){const k=createPublicKey({key:b64(s,44),type:'spki',format:'der'});check(k.asymmetricKeyType==='ed25519'&&k.export({type:'spki',format:'der'}).toString('base64url')===s);return k;}
function signed(k,kind,body){return {body,sig:sign(null,bytes([D,kind,body]),k.secret).toString('base64url')};}
function opened(k,kind,s){shape(s,'body sig');check(verify(null,bytes([D,kind,s.body]),pub(k),b64(s.sig,64)));return s.body;}
function jwk(k){shape(k,'crv kty x');check(k.kty==='OKP'&&k.crv==='X25519');const raw=b64(k.x,32);check(raw.some(v=>v!==0));return k;}
function exportedPublic(k){
 check(k&&typeof k==='object'&&Object.getPrototypeOf(k)===Object.prototype);
 const allowed=new Set(['kty','crv','x','ext','key_ops']);check(Reflect.ownKeys(k).every(key=>allowed.has(key)));
 if(Object.hasOwn(k,'ext'))check(k.ext===true);
 if(Object.hasOwn(k,'key_ops'))eq(k.key_ops,[]);
 return jwk({kty:k.kty,crv:k.crv,x:k.x});
}
function point(p,representation){
 shape(p,'pin pointHex');const h=canonicalPoint(p.pointHex),v=parse(p.pin,4096);
 check(representation==='string'||representation==='object');
 if(representation==='string')check(v===h);
 else{shape(v,'commitment');check(v.commitment===h);}
 return p;
}
function identity(r,x){
 check(R.includes(r));
 if(E.includes(r)){shape(x,'ed x');jwk(x.x);}
 else{
  shape(x,'ed x blind source target representation');jwk(x.x);canonicalPoint(parse(x.blind,4096));
  point(x.source,x.representation);point(x.target,x.representation);
  check(new Set([parse(x.blind,4096),x.source.pointHex,x.target.pointHex]).size===3);
 }
 pub(x.ed);return x;
}
function validatorKeys(v){shape(v,'v0 v1 v2 v3');for(const r of V)pub(v[r]);check(new Set(V.map(r=>v[r])).size===4);return v;}
function signerKeys(b,ids){return [b.owner,b.setup,...R.map(r=>ids[r].ed),...V.map(r=>b.validators[r])];}
function base(b){shape(b,'domain owner setup validators work source target epoch challenge expires');pub(b.owner);pub(b.setup);validatorKeys(b.validators);check(new Set([b.owner,b.setup,...V.map(r=>b.validators[r])]).size===6);check(b.domain===D&&b.epoch===1&&Number.isSafeInteger(b.expires));for(const k of ['work','source','target','challenge'])b64(b[k],32);check(new Set([b.work,b.source,b.target,b.challenge]).size===4);check(b.expires>Date.now()&&b.expires<=Date.now()+180000);}
function initial(x){shape(x,'ed x');pub(x.ed);jwk(x.x);return x;}
function roster(b,ids){base(b);shape(ids,'source target p0 p1');for(const r of R)initial(ids[r]);check(new Set(signerKeys(b,ids)).size===ALL.length);check(new Set(R.map(r=>ids[r].x.x)).size===4);return ids;}
function enrollment(b,ids,s){const a=opened(b.owner,'enrollment',s);eq(a,{base:b,roles:R,ids:roster(b,ids)});return a;}
function manifest(m){shape(m,'base ids enrollment descriptor receipts');base(m.base);b64(m.enrollment,32);b64(m.descriptor,32);shape(m.receipts,'source target p0 p1');shape(m.ids,'source target p0 p1');for(const r of R){identity(r,m.ids[r]);b64(m.receipts[r],32);}check(new Set(signerKeys(m.base,m.ids)).size===ALL.length);check(new Set(R.map(r=>m.ids[r].x.x)).size===4);check(new Set(P.flatMap(r=>[parse(m.ids[r].blind,4096),...E.map(e=>m.ids[r][e].pointHex)])).size===6);return m;}
function matchIds(m,ids){for(const r of R)eq({ed:m.ids[r].ed,x:m.ids[r].x},ids[r]);}
function mapRoles(fn){return Object.fromEntries(R.map(r=>[r,fn(r)]));}
function materialType(r){check(R.includes(r));return E.includes(r)?'blindedGlobal':'factor';}
function provisionBinding(a,r){const b=a.base;return {domain:D,kind:'provision',owner:b.owner,setup:b.setup,enrollment:hash(a),work:b.work,epoch:b.epoch,source:b.source,target:b.target,challenge:b.challenge,expires:b.expires,role:r,recipient:a.ids[r].ed,key:a.ids[r].x,material:materialType(r)};}
function descriptor(a,s){const d=opened(a.base.setup,'descriptor',s);shape(d,'enrollment pins');eq(d.enrollment,hash(a));shape(d.pins,'p0 p1');for(const r of P)canonicalPoint(parse(d.pins[r],4096));check(d.pins.p0!==d.pins.p1);return d;}
function provisionEnvelope(a,r,s){const z=opened(a.base.setup,'provision',s);shape(z,'binding jwe');eq(z.binding,provisionBinding(a,r));inspectJwe(z.jwe,z.binding);return z;}
function provisionReceipt(a,r,s,id,envelope){const z=opened(a.ids[r].ed,'provision-receipt',s);identity(r,id);eq({ed:id.ed,x:id.x},a.ids[r]);eq(z,{enrollment:hash(a),role:r,identity:id,material:materialType(r),envelope:hash(envelope),pin:P.includes(r)?id.blind:null});return z;}
function finalCheck(b,ids,a,d,s){const m=manifest(opened(b.owner,'authorization',s));eq(m.base,b);eq(m.enrollment,hash(a));eq(m.descriptor,hash(d));matchIds(m,ids);const pins=descriptor(a,d).pins;for(const r of P)eq(m.ids[r].blind,pins[r]);return m;}
function blind(h){return new pep.BlindingCommitment(pep.ScalarNonZero.fromHex(hex(h))).toJSON();}
function binding(m,r,e,certificateTip){check(P.includes(r)&&E.includes(e));if(e==='source')check(certificateTip===null);else hex(certificateTip);return {domain:D,manifest:hash(m),owner:m.base.owner,role:r,issuer:m.ids[r].ed,endpoint:e,recipient:m.ids[e].ed,context:m.base[e],epoch:m.base.epoch,key:m.ids[e].x,challenge:m.base.challenge,certificateTip};}
function header(b){return {alg:'ECDH-ES',enc:'A256GCM',typ:b.kind==='provision'?'astra-provision+jwe':'astra-share+jwe',kid:hash(b)};}
function inspectJwe(j,b){const a=str(j,8192).split('.');check(a.length===5&&a[1]==='');const raw=utf8(b64(a[0]));check(Buffer.byteLength(raw)<=2048);const h=JSON.parse(raw);shape(h,'alg enc typ kid epk');jwk(h.epk);check(h.epk.x!==b.key.x);eq(h,{...header(b),epk:h.epk});check(Buffer.from(JSON.stringify(h)).toString('base64url')===a[0]);b64(a[2],12);b64(a[3],64);b64(a[4],16);return h;}
function envelope(m,s,r,e,tip){check(P.includes(r)&&E.includes(e));const a=opened(m.ids[r].ed,'share',s);shape(a,'binding jwe proof');check(a.binding.certificateTip===tip,'tip-mismatch');eq(a.binding,binding(m,r,e,tip));str(a.proof,32768);inspectJwe(a.jwe,a.binding);return a;}
function artifact(m,s){const a=opened(m.ids.source.ed,'artifact',s);shape(a,'manifest work cipher commitment signer session');eq(a.manifest,hash(m));eq(a.work,m.base.work);eq(a.signer,m.ids.source.ed);canonicalPoint(a.session);b64(a.commitment,32);str(a.cipher,65536);return a;}
function step(m,c,r,s){const a=opened(m.ids[r].ed,'transform',s);shape(a,'manifest role input proof');eq(a.manifest,hash(m));eq(a.role,r);eq(a.input,hash(c));str(a.proof,98304);const p=m.ids[r];return str(reconstruct(c,a.proof,{source:p.source,recipient:p.target},p.representation),65536);}
function chain(m,a,steps){check(Array.isArray(steps)&&steps.length<=2);return steps.reduce((c,s,i)=>step(m,c,P[i],s),artifact(m,a).cipher);}
function digestHex(v){return sha256(bytes(v));}
function signatureHex(s){check(typeof s==='string'&&/^[0-9a-f]{128}$/.test(s));return s;}
function transitionShape(t){
 shape(t,'proposal ownerSignature');signatureHex(t.ownerSignature);
 const p=shape(t.proposal,'config deployment workId epoch previous commitment ciphertext evidence');
 for(const k of ['config','previous','commitment','ciphertext','evidence'])hex(p[k]);
 check(p.deployment===DEPLOYMENT&&p.epoch===1);b64(p.workId,32);return t;
}
function voteShape(v){shape(v,'id signature');check(V.includes(v.id));signatureHex(v.signature);return v;}
function candidate(m,s,steps){
 manifest(m);check(Array.isArray(steps)&&steps.length===P.length);
 const final=chain(m,s,steps),b=m.base;
 const seed=b64(s.body.commitment,32).toString('hex');
 const genesis=digestHex([D,'genesis',s,m]);
 const c=committee({deployment:DEPLOYMENT,workId:b.work,owner:publicHex(pub(b.owner)),seed,genesis,
  voters:V.map(id=>({id,key:publicHex(pub(b.validators[id]))}))});
 const proposal={config:c.config,deployment:DEPLOYMENT,workId:b.work,epoch:b.epoch,
  previous:c.genesis.digest,commitment:seed,ciphertext:digestHex([D,'ciphertext',final]),
  evidence:digestHex([D,'evidence',s,steps])};
 const tip={epoch:b.epoch,digest:c.digest(proposal)};
 return {c,proposal,tip,final};
}
function certified(m,s,steps,cert){
 const expected=candidate(m,s,steps);
 shape(cert,'authorization votes');transitionShape(cert.authorization);
 eq(cert.authorization.proposal,expected.proposal);
 let tip;
 try{tip=expected.c.history([cert],expected.tip);}
 catch(err){if(knownError(err,certificateErrors))throw new Rejection('certificate-invalid');throw err;}
 eq(tip,expected.tip);
 return {final:expected.final,tip:hex(tip.digest)};
}
function releasePins(q,tip){return {tip:hex(tip),certificate:hash(q.certificate),artifact:hash(q.artifact),steps:q.steps.map(s=>hash(s)),proofs:q.steps.map(s=>hash(s.body.proof))};}
function verifyRelease(m,q){
 try{return certified(m,q.artifact,q.steps,q.certificate);}
 catch(err){if(err instanceof Rejection)throw new Rejection('certificate-invalid');throw err;}
}
function validator(role){
 check(V.includes(role));const signing=ed();let stage=0,b,ids,m;
 return async q=>{
  if(stage===0){shape(q,'op');check(q.op==='register');stage=1;return {ed:signing.pub};}
  if(stage===1){
   shape(q,'op base ids');check(q.op==='pin');roster(q.base,q.ids);
   eq(q.base.validators[role],signing.pub);b=q.base;ids=q.ids;stage=2;return {ok:true};
  }
  if(stage===2){
   shape(q,'op enrollment descriptor authorization');check(q.op==='authorize');
   const a=enrollment(b,ids,q.enrollment);
   const sealed=finalCheck(b,ids,a,q.descriptor,q.authorization);
   eq(sealed.base,b);eq(sealed.base.validators[role],signing.pub);
   m=sealed;stage=3;return {ok:true};
  }
  check(stage===3&&m);shape(q,'op artifact steps transition');check(q.op==='vote');stage=-1;
  const expected=candidate(m,q.artifact,q.steps);
  transitionShape(q.transition);eq(q.transition.proposal,expected.proposal);
  const dir=mkdtempSync(nodePath.join(tmpdir(),'astra-cert-'));
  const replica=expected.c.replica(nodePath.join(dir,'vote.sqlite'),role,signing.secret,'init');
  try{
   const vote=replica.vote(q.transition,[],expected.c.genesis);
   voteShape(vote);eq(vote.id,role);stage=4;return vote;
  }finally{replica.close();}
 };
}
function scalar(seed,ctx){return pep.makeAttributeRekeyFactor(new pep.RekeyingSecret(new Uint8Array(Buffer.from(seed,'utf8'))),new pep.EncryptionContext(ctx)).scalar();}
function session(h,values){return pep.makeAttributeSessionKey(pep.BlindedAttributeGlobalSecretKey.fromHex(h),values.map(v=>pep.AttributeSessionKeyShare.fromHex(v)));}
function flip(s){return (s[0]==='A'?'B':'A')+s.slice(1);}
function mutateJwe(j){const a=j.split('.');a[4]=flip(a[4]);return a.join('.');}

function authority(role){
 const signing=ed();let stage=0,b,ids,a,d,variant,finalManifest;
 return async q=>{
  if(stage===0){shape(q,'op');check(q.op==='register');stage=1;return {ed:signing.pub};}
  if(role==='owner'){
   if(stage===1){shape(q,'op setup validators variant');check(q.op==='base'&&variants.includes(q.variant));pub(q.setup);validatorKeys(q.validators);variant=q.variant;b={domain:D,owner:signing.pub,setup:q.setup,validators:q.validators,epoch:1,work:rand(),source:rand(),target:rand(),challenge:rand(),expires:Date.now()+120000};base(b);stage=2;return b;}
   if(stage===2){shape(q,'op base ids');check(q.op==='enroll');eq(q.base,b);ids=roster(b,q.ids);a={base:b,roles:R,ids};stage=3;return signed(signing,'enrollment',a);}
   if(stage===4){
    shape(q,'op artifact steps');check(q.op==='transition'&&finalManifest);stage=-1;
    const expected=candidate(finalManifest,q.artifact,q.steps),p=expected.proposal;
    const evidence=variant==='false-evidence'?(p.evidence[0]==='0'?'1':'0')+p.evidence.slice(1):p.evidence;
    const t=expected.c.authorize(signing.secret,expected.c.genesis,p.ciphertext,evidence);
    eq(t.proposal,{...p,evidence});stage=5;return t;
   }
   check(stage===3);shape(q,'op enrollment descriptor envelopes receipts');check(q.op==='finalize');base(b);eq(enrollment(b,ids,q.enrollment),a);
   d=q.descriptor;const pins=descriptor(a,d).pins;shape(q.envelopes,'source target p0 p1');shape(q.receipts,'source target p0 p1');
   const full=mapRoles(r=>{const env=q.envelopes[r],s=q.receipts[r];provisionEnvelope(a,r,env);const z=opened(ids[r].ed,'provision-receipt',s);provisionReceipt(a,r,s,z.identity,env);if(P.includes(r))eq(z.identity.blind,pins[r]);return z.identity;});
   const digests=mapRoles(r=>hash(q.receipts[r]));check(new Set(Object.values(digests)).size===4);
   const m=manifest({base:b,ids:full,enrollment:hash(a),descriptor:hash(d),receipts:digests});matchIds(m,ids);finalManifest=m;stage=4;return signed(signing,'authorization',m);
  }
  check(role==='setup');
  if(stage===1){shape(q,'op base ids variant');check(q.op==='pin'&&variants.includes(q.variant));b=q.base;ids=roster(b,q.ids);eq(b.setup,signing.pub);variant=q.variant;stage=2;return {ok:true};}
  if(stage===2){shape(q,'op enrollment');check(q.op==='seal');a=enrollment(b,ids,q.enrollment);stage=-1;
   const material=materials(),pins={p0:blind(material.factors[0]),p1:blind(material.factors[1])};
   d=signed(signing,'descriptor',{enrollment:hash(a),pins});descriptor(a,d);
   const envelopes={};
   for(const r of R){const binding=provisionBinding(a,r);let value=E.includes(r)?material.blinded:material.factors[P.indexOf(r)];
    if(variant==='wrong-setup-factor'&&r==='p0')value=material.factors[1];
    let jwe=await new CompactEncrypt(Buffer.from(nonidentity(value),'ascii')).setProtectedHeader(header(binding)).encrypt(await importJWK(binding.key,'ECDH-ES'));
    if(variant==='corrupt-setup'&&r==='source')jwe=mutateJwe(jwe);
    envelopes[r]=signed(signing,'provision',{binding,jwe});
   }
   stage=3;return {descriptor:d,envelopes};
  }
  check(stage===3);shape(q,'op authorization');check(q.op==='authorize');finalCheck(b,ids,a,d,q.authorization);stage=4;return {ok:true};
 };
}
async function custodian(role){
 if(role==='owner'||role==='setup')return authority(role);
 if(V.includes(role))return validator(role);
 const endpoint=E.includes(role), signing=ed(), sent=new Set(), shares=new Map();
 const x=await generateKeyPair('ECDH-ES',{crv:'X25519'});
 const registered=initial({ed:signing.pub,x:exportedPublic(await exportJWK(x.publicKey))});
 let setup,id,m,seed,tr,keys,done=false,stage=0,a,d,receipt,transformed,release;
 let generated=0,derived=0;
 function state(){return {generated,derived,ready:!!keys,verified:shares.size,authorized:!!release};}
 return async q=>{
  check(!done);
  if(stage===0){shape(q,'op');check(q.op==='register');stage=1;return registered;}
  if(stage===1){shape(q,'op base ids variant');check(q.op==='pin'&&variants.includes(q.variant));roster(q.base,q.ids);eq(q.ids[role],registered);setup={base:q.base,ids:q.ids,variant:q.variant};stage=2;return {ok:true};}
  if(stage===2){shape(q,'op enrollment descriptor envelope');check(q.op==='provision');a=enrollment(setup.base,setup.ids,q.enrollment);d=q.descriptor;const pins=descriptor(a,d).pins;
   const z=provisionEnvelope(a,role,q.envelope),h=inspectJwe(z.jwe,z.binding);stage=-1;
   const result=await decryptEnvelope(z.jwe,x.privateKey);eq(result.protectedHeader,h);
   const raw=Buffer.from(result.plaintext);check(raw.length===64&&raw.every(c=>(c>=48&&c<=57)||(c>=97&&c<=102)));const value=nonidentity(raw.toString('ascii'));
   if(endpoint){const key=pep.BlindedAttributeGlobalSecretKey.fromHex(value);eq(key.toHex(),value);setup.material=value;id=registered;}
   else{
    const factor=pep.BlindingFactor.fromHex(value);eq(factor.toHex(),value);const pin=blind(value);eq(pin,pins[role]);
    seed=rand();tr=new pep.DistributedTranscryptor(rand(),seed,pep.BlindingFactor.fromHex(value));
    const u=shape(conformance(seed,setup.base.source),'representation pin pointHex'),v=shape(conformance(seed,setup.base.target),'representation pin pointHex');eq(u.representation,v.representation);
    id={...registered,blind:pin,representation:u.representation,source:{pin:u.pin,pointHex:u.pointHex},target:{pin:v.pin,pointHex:v.pointHex}};
   }
   identity(role,id);receipt=signed(signing,'provision-receipt',{enrollment:hash(a),role,identity:id,material:materialType(role),envelope:hash(q.envelope),pin:endpoint?null:id.blind});stage=3;return receipt;
  }
  if(stage===3){shape(q,'op authorization');check(q.op==='authorize');const candidate=finalCheck(setup.base,setup.ids,a,d,q.authorization);eq(candidate.ids[role],id);eq(candidate.receipts[role],hash(receipt));m=candidate;stage=4;return {ok:true};}
  check(stage===4&&m);
  base(m.base);
  if(q.op==='state'&&(role==='target'||!endpoint)){shape(q,'op');return state();}
  if(role==='target'&&q.op==='authorize-release'){
   shape(q,'op artifact steps certificate');check(!release,'authorization-used');check(!keys&&shares.size===0&&derived===0);
   const verified=verifyRelease(m,q);release=releasePins(q,verified.tip);
   return {tip:release.tip,ready:!!keys,verified:shares.size,derived};
  }
  if(!endpoint&&q.op==='issue'){
   const e=q.endpoint;check(E.includes(e));let tip=null;
   if(e==='source'){
    shape(q,'op endpoint');check(sent.size===0&&!transformed);
   }else{
    check(!sent.has('target'),'release-used');
    check(transformed&&sent.size===1&&sent.has('source'),'transform-required');
    check(Object.hasOwn(q,'certificate')&&q.certificate!==null,'certificate-required');
    shape(q,'op endpoint artifact steps certificate');
    const verified=verifyRelease(m,q);
    eq(hash(q.artifact),transformed.artifact);
    eq(q.steps.slice(0,P.indexOf(role)+1).map(s=>hash(s)),transformed.prefix);
    tip=verified.tip;release=releasePins(q,tip);base(m.base);
   }
   sent.add(e);
   const ctx=new pep.EncryptionContext(m.base[e]);
   if(e==='target'){check(release&&release.tip===tip&&generated===0);generated++;}
   const [share,proof]=tr.attributeSessionKeyShareWithProof(ctx);
   let value=share.toHex(),proofText=proof.toJSON(),b=binding(m,role,e,tip),key=m.ids[e].x;
   const mode=(role==='p0'&&e==='source')||(role==='p1'&&e==='target')?setup.variant:'valid';
   if((mode==='wrong-share'&&e==='source')||(mode==='wrong-target-share'&&e==='target')){
    verifyActualShare(value,proofText,id.blind,id[e].pointHex);
    const [other]=tr.attributeSessionKeyShareWithProof(new pep.EncryptionContext(rand()));
    const different=other.toHex();check(different!==value);value=different;
   }
   if(mode==='wrong-certificate-tip'&&e==='target')b={...b,certificateTip:(tip[0]==='0'?'1':'0')+tip.slice(1)};
   if(mode==='altered-proof')proofText=proofText+'!';
   if(mode==='wrong-key'&&e==='source')key=exportedPublic(await exportJWK((await generateKeyPair('ECDH-ES',{crv:'X25519'})).publicKey));
   if(mode==='wrong-role')b={...b,role:'p1'};
   if(mode==='wrong-context')b={...b,context:m.base.target};
   let jwe=await new CompactEncrypt(Buffer.from(hex(value),'ascii')).setProtectedHeader(header(b)).encrypt(await importJWK(key,'ECDH-ES'));
   if(mode==='corrupt-jwe')jwe=mutateJwe(jwe);
   if(mode==='malformed-envelope')return signed(signing,'share',{'binding,jwe':b,proof:proofText});
   return signed(signing,'share',{binding:b,jwe,proof:proofText});
  }
  if(endpoint&&q.op==='accept'){
   shape(q,'op role envelope');const r=q.role;check(P.includes(r));
   if(role==='target')check(release,'release-required');
   check(!shares.has(r)&&!keys,'duplicate-share');
   const tip=role==='target'?release.tip:null;
   const a=envelope(m,q.envelope,r,role,tip),h=inspectJwe(a.jwe,a.binding);
   const result=await decryptEnvelope(a.jwe,x.privateKey);eq(result.protectedHeader,h);
   const plaintext=Buffer.from(result.plaintext);check(plaintext.length===64&&plaintext.every(c=>(c>=48&&c<=57)||(c>=97&&c<=102)));
   const v=hex(plaintext.toString('ascii')),p=m.ids[r];
   checkedShare(v,a.proof,p.blind,p[role].pointHex);
   shares.set(r,{value:v,tip});
   const verified=shares.size;
   if(verified===P.length){
    check(!keys&&derived===0&&P.every(k=>shares.has(k)&&shares.get(k).tip===tip));
    if(role==='target')check(release&&release.tip===tip,'release-required');
    base(m.base);const values=P.map(k=>shares.get(k).value);
    // Keep the source point inspection independent of the wrapper retained for encryption.
    const sessionPoint=role==='source'?canonicalPoint(session(setup.material,values).public[0].toHex()):null;
    const active=session(setup.material,values);
    keys={active,sessionPoint,tip};derived++;shares.clear();
   }
   return {ready:!!keys,verified,derived};
  }
  if(role==='source'&&q.op==='create'){
   shape(q,'op');check(keys);done=true;
   const inner={manifest:hash(m),work:m.base.work,salt:rand(),synthetic:rand()};
   const payload=signed(signing,'inside',inner),commitment=hash([D,'salted',payload]);
   const sessionPoint=keys.sessionPoint;
   const cipher=pep.encryptLongAttribute(pep.LongAttribute.fromStringPadded(canon(payload)),keys.active.public).serialize();
   return signed(signing,'artifact',{manifest:hash(m),work:m.base.work,cipher,commitment,signer:id.ed,session:sessionPoint});
  }
  if(!endpoint&&q.op==='transform'){
   shape(q,'op artifact steps');check(!transformed&&sent.size===1&&sent.has('source')&&!release&&generated===0&&Array.isArray(q.steps)&&q.steps.length===P.indexOf(role));
   const input=chain(m,q.artifact,q.steps);
   const proof=pep.VerifiableRekey2Batch.newProof(input.split('|').map(v=>pep.ElGamal.fromBase64(v)),scalar(seed,m.base.source),scalar(seed,m.base.target)).toJSON();
   const result=signed(signing,'transform',{manifest:hash(m),role,input:hash(input),proof});
   transformed={artifact:hash(q.artifact),prefix:[...q.steps,result].map(s=>hash(s))};
   return result;
  }
  if(role==='target'&&q.op==='receive'){
   check(release,'release-required');
   shape(q,'op artifact steps certificate');
   check(keys&&derived===1&&keys.tip===release.tip,'key-incomplete');
   check(Array.isArray(q.steps)&&q.steps.length===P.length);
   const supplied=releasePins(q,release.tip);
   check(canon(supplied)===canon(release),'input-mismatch');
   const {final,tip}=verifyRelease(m,q);eq(tip,release.tip);done=true;
   const a=q.artifact.body;
   const raw=pep.decryptLongAttribute(pep.LongEncryptedAttribute.deserialize(final),keys.active.secret).toStringPadded();
   const payload=parse(raw,8192);
   const inner=opened(m.ids.source.ed,'inside',payload);shape(inner,'manifest work salt synthetic');eq(inner.manifest,hash(m));eq(inner.work,m.base.work);b64(inner.salt,32);b64(inner.synthetic,32);eq(hash([D,'salted',payload]),a.commitment);
   base(m.base);
   return signed(signing,'receipt',{manifest:hash(m),work:m.base.work,owner:m.base.owner,recipient:id.ed,challenge:m.base.challenge,artifactDigest:hash(q.artifact),commitment:a.commitment,cipherDigest:hash(final),certificateTip:tip,verified:true});
  }
  // A well-framed command outside this custodian's permitted state is invalid.
  throw new Rejection('invalid');
 };
}

function lines(stream,onLine,fail){
 let buf=Buffer.alloc(0),n=0,stopped=false;
 function reject(){if(stopped)return;stopped=true;fail();}
 stream.on('data',chunk=>{
  if(stopped)return;
  try{
   let start=0,i;
   while((i=chunk.indexOf(10,start))>=0){
    check(++n<=LIMIT&&buf.length+i-start<MAX);
    const frame=Buffer.concat([buf,chunk.subarray(start,i)]);buf=Buffer.alloc(0);start=i+1;
    check(frame.length>0);onLine(parse(utf8(frame)));if(stopped)return;
   }
   check(buf.length+chunk.length-start<MAX);buf=Buffer.concat([buf,chunk.subarray(start)]);
  }catch{reject();}
 });
 stream.on('error',reject);stream.on('end',()=>{if(buf.length)reject();});
}
function line(v){const s=canon(v)+'\n';check(Buffer.byteLength(s)<=MAX);return s;}
async function child(role,probe=null){
 const handle=await custodian(role);let busy=false,failed=false;
 process.stdout.on('error',()=>process.exit(1));
 const fail=()=>{if(failed)return;failed=true;process.exitCode=1;process.stdin.destroy();process.exit(1);};
 function reject(err){
  if(failed)return;
  if(!(err instanceof Rejection)||!reasons.has(err.reason))return fail();
  const reason=err.reason;
  failed=true;process.stdin.destroy();process.stdout.write(line({error:'rejected',reason}),err=>process.exit(err?1:2));
 }
 lines(process.stdin,q=>{
  check(!busy);busy=true;
  if(probe!==null&&q.op==='probe'){
   shape(q,'op');
   if(probe==='crash')return process.stdout.write(line({error:'rejected',reason:'invalid'}),()=>process.exit(1));
   if(probe==='timeout')return;
   return fail();
  }
  handle(q).then(v=>{if(!failed){busy=false;process.stdout.write(line({result:v}));}},reject).catch(fail);
 },fail);
 process.stdin.on('end',()=>{if(busy)fail();});
}
function launch(role,observe,probe=null){
 check(ALL.includes(role));
 check(probe===null||(role==='owner'&&['crash','timeout'].includes(probe)));
 const env={};for(const k of ['SystemRoot','WINDIR','TEMP','TMP','TMPDIR'])if(process.env[k])env[k]=process.env[k];
 const args=probe===null?[path,'--custodian',role]:[path,'--transport-probe',probe];
 const cp=spawn(process.execPath,args,{shell:false,windowsHide:true,stdio:['pipe','pipe','ignore'],env});
 let pending,closed=false,closing=false,failed=false,count=0,rejection,confirmed=false;
 const exited=new Promise(ok=>cp.once('close',(code,signal)=>{
  closed=true;
  if(!failed&&pending&&rejection&&code===2&&signal===null){
   const p=pending;pending=null;clearTimeout(p.timer);failed=true;confirmed=true;p.reject(diagnostic('protocol',rejection));
  }else if(!closing||pending||code!==0||signal!==null)fail();
  ok();
 }));
 function fail(kind='transport'){
  if(failed)return;failed=true;
  if(pending){const p=pending;pending=null;clearTimeout(p.timer);p.reject(diagnostic(typeof kind==='string'?kind:'transport'));}
  if(!closed){try{cp.kill();}catch{}}
 }
 cp.on('error',fail);cp.stdin.on('error',fail);
 lines(cp.stdout,v=>{
  check(!failed&&!closing&&pending&&!rejection);const p=pending;
  if(Object.hasOwn(v,'error')){shape(v,'error reason');check(v.error==='rejected'&&reasons.has(v.reason));rejection=v.reason;return;}
  shape(v,'result');let result;
  try{observe(role,p.op,p.endpoint,v.result);result=validateResult(role,p.op,v.result);}catch(err){fail(err instanceof Rejection?'parent':'internal');return;}
  pending=null;clearTimeout(p.timer);p.resolve(result);
 },fail);
 return {
  ask(q){
   check(!failed&&!closed&&!closing&&!pending&&++count<=LIMIT);const data=line(q);
   const timeout=probe==='timeout'&&q.op==='probe'?250:TIME;
   return new Promise((resolve,reject)=>{pending={resolve,reject,op:q.op,endpoint:q.endpoint,timer:setTimeout(()=>fail('timeout'),timeout)};try{cp.stdin.write(data);}catch{fail();}});
  },
  async close(){
   closing=true;if(pending)fail();
   if(!closed){
    const t=setTimeout(fail,2000);let deadline;
    try{if(!failed)cp.stdin.end();await Promise.race([exited,new Promise(ok=>{deadline=setTimeout(()=>{fail();ok();},5000);})]);}
    finally{clearTimeout(t);clearTimeout(deadline);}
   }
   return closed&&(confirmed||!failed);
  }
 };
}
function validateResult(role,op,v){
 if(op==='register'){if(R.includes(role))return initial(v);shape(v,'ed');pub(v.ed);return v;}
 if(op==='base'&&role==='owner'){base(v);return v;}
 if(op==='pin'||op==='authorize'){eq(v,{ok:true});return v;}
 if(op==='transition'&&role==='owner')return transitionShape(v);
 if(op==='vote'&&V.includes(role)){voteShape(v);eq(v.id,role);return v;}
 if(op==='seal'&&role==='setup'){
  shape(v,'descriptor envelopes');shape(v.descriptor,'body sig');b64(v.descriptor.sig,64);shape(v.descriptor.body,'enrollment pins');shape(v.descriptor.body.pins,'p0 p1');shape(v.envelopes,'source target p0 p1');
  for(const r of R){const s=shape(v.envelopes[r],'body sig');b64(s.sig,64);shape(s.body,'binding jwe');str(s.body.jwe,8192);}
  return v;
 }
 if(op==='enroll'&&role==='owner'){shape(v,'body sig');b64(v.sig,64);shape(v.body,'base roles ids');return v;}
 if(op==='finalize'&&role==='owner'){shape(v,'body sig');b64(v.sig,64);manifest(v.body);return v;}
 if(op==='provision'&&R.includes(role)){shape(v,'body sig');b64(v.sig,64);shape(v.body,'enrollment role identity material envelope pin');identity(role,v.body.identity);return v;}
 if(op==='state'){check(role==='target'||P.includes(role));shape(v,'generated derived ready verified authorized');check(typeof v.ready==='boolean'&&typeof v.authorized==='boolean'&&[0,1].includes(v.generated)&&[0,1].includes(v.derived)&&[0,1,2].includes(v.verified));return v;}
 if(op==='authorize-release'){check(role==='target');shape(v,'tip ready verified derived');hex(v.tip);check(v.ready===false&&v.verified===0&&v.derived===0);return v;}
 if(op==='accept'){check(E.includes(role));shape(v,'ready verified derived');check(typeof v.ready==='boolean'&&[1,2].includes(v.verified)&&[0,1].includes(v.derived));return v;}
 shape(v,'body sig');b64(v.sig,64);
 if(op==='issue'&&P.includes(role))shape(v.body,'binding jwe proof');
 else if(op==='create'&&role==='source')shape(v.body,'manifest work cipher commitment signer session');
 else if(op==='transform'&&P.includes(role))shape(v.body,'manifest role input proof');
 else if(op==='receive'&&role==='target'){shape(v.body,'manifest work owner recipient challenge artifactDigest commitment cipherDigest certificateTip verified');hex(v.body.certificateTip);}
 else throw Error('rejected');
 return v;
}
function materials(){
 const g=pep.makeDistributedAttributeGlobalKeys(2);check(Array.isArray(g)&&g.length===3);
 const [,blinded,factors]=g;
 check(blinded instanceof pep.BlindedAttributeGlobalSecretKey&&Array.isArray(factors)&&factors.length===2&&factors.every(f=>f instanceof pep.BlindingFactor));
 const values=factors.map(f=>hex(f.toHex()));check(values[0]!==values[1]);
 return {blinded:hex(blinded.toHex()),factors:values};
}
// Fixed synthetic owner child only. No caller-controlled executable, arguments or environment.
export async function transportProbe(mode){
 check(mode==='crash'||mode==='timeout');
 const worker=launch('owner',()=>{},mode);
 try{
  await worker.ask({op:'register'});
  try{await worker.ask({op:'probe'});}
  catch(err){if(err instanceof Diagnostic)return err.kind;throw err;}
  throw diagnostic('unexpected');
 }finally{await worker.close();}
}
export async function run(variant='valid'){
 check(variants.includes(variant));
 if(['certificate-substitution','foreign-target-certificate'].includes(variant)){
  const donor={};
  try{await runOnce('valid',donor);check(donor.certificate);}catch{throw Error('relay rejected at donor');}
  return runOnce(variant,null,donor.certificate);
 }
 return runOnce(variant);
}
async function runOnce(variant,capture=null,foreignCertificate=null){
 const workers={};let phase='setup',success=false,certifiedParent=false,targetEnvelopes=0,preCertEnvelopes=0,failure;
 const observe=(r,op,e,v)=>{
  if(P.includes(r)&&op==='issue'&&(e==='target'||v?.body?.binding?.endpoint==='target')){
   targetEnvelopes++;if(!certifiedParent)preCertEnvelopes++;
   check(certifiedParent);
  }
 };
 try{
  for(const r of ALL)workers[r]=launch(r,observe);
  const ask=(r,q)=>workers[r].ask(q);
  const targetState=async(authorized,verified,ready=false)=>eq(await ask('target',{op:'state'}),{generated:0,derived:ready?1:0,ready,verified,authorized});
  const proxyState=async(r,generated)=>eq(await ask(r,{op:'state'}),{generated,derived:0,ready:false,verified:0,authorized:generated===1});
  const registrations=Object.fromEntries(await Promise.all(ALL.map(async r=>[r,await ask(r,{op:'register'})])));
  const validators=validatorKeys(Object.fromEntries(V.map(r=>[r,registrations[r].ed])));
  const owner={pub:registrations.owner.ed},b=await ask('owner',{op:'base',setup:registrations.setup.ed,validators,variant});eq(b.owner,owner.pub);eq(b.setup,registrations.setup.ed);eq(b.validators,validators);
  const ids=roster(b,mapRoles(r=>registrations[r]));
  for(const r of ['setup',...R])eq(await ask(r,{op:'pin',base:b,ids,variant}),{ok:true});
  phase='validator-pin';
  for(const r of V){
   let pinned=b;
   if(r==='v0'&&variant==='validator-registration')pinned={...b,validators:{...validators,v0:validators.v1,v1:validators.v0}};
   if(r==='v0'&&variant==='validator-base')pinned={...b,challenge:rand()};
   eq(await ask(r,{op:'pin',base:pinned,ids}),{ok:true});
  }
  phase='enrollment';const enrollCommand={op:'enroll',base:b,ids};const enrolled=await ask('owner',enrollCommand);const a0=enrollment(b,ids,enrolled);
  const sealCommand={op:'seal',enrollment:enrolled};
  if(variant==='malformed-enrollment')sealCommand.enrollment={...enrolled,body:{...enrolled.body,roles:[...R].reverse()}};
  const sealed=await ask('setup',sealCommand);
  if(variant==='enrollment-replay'){phase='enrollment-replay';await ask('setup',sealCommand);}
  phase='provision';const {descriptor:d,envelopes}=sealed;descriptor(a0,d);
  if(variant==='swapped-setup')[envelopes.source,envelopes.target]=[envelopes.target,envelopes.source];
  if(variant==='forged-setup')envelopes.source.sig=flip(envelopes.source.sig);
  const receipts={};
  for(const r of R){const s=await ask(r,{op:'provision',enrollment:enrolled,descriptor:d,envelope:envelopes[r]});provisionReceipt(a0,r,s,s.body.identity,envelopes[r]);receipts[r]=s;}
  if(variant==='before-final'){phase='before-final';await ask('p0',{op:'issue',endpoint:'source'});}
  phase='finalization';
  if(variant==='wrong-receipt')receipts.p0=receipts.p1;
  if(variant==='bad-pin'){phase='pin';receipts.p0.body.identity.source.pin=receipts.p0.body.identity.target.pin;}
  const finalize={op:'finalize',enrollment:enrolled,descriptor:d,envelopes,receipts};
  let authorization=await ask('owner',finalize);const m=finalCheck(b,ids,a0,d,authorization);
  for(const r of R){eq(m.receipts[r],hash(receipts[r]));eq(m.ids[r],receipts[r].body.identity);}
  if(variant==='owner-replay'){phase='owner-replay';await ask('owner',finalize);}
  phase='authorization';if(variant==='forged-owner')authorization={...authorization,sig:flip(authorization.sig)};
  for(const r of ['setup',...R])eq(await ask(r,{op:'authorize',authorization}),{ok:true});
  phase='validator-authorization';
  for(const r of V){
   const sealed=r==='v0'&&variant==='validator-authorization'?{...authorization,sig:flip(authorization.sig)}:authorization;
   eq(await ask(r,{op:'authorize',enrollment:enrolled,descriptor:d,authorization:sealed}),{ok:true});
  }
  if(variant==='replay'){phase='replay';await ask('target',{op:'authorize',authorization});}
  for(const r of P){
   const e='source';phase='issue';const s=await ask(r,{op:'issue',endpoint:e});
   phase='delivery';envelope(m,s,r,e,null);
   const q={op:'accept',role:r,envelope:s};eq(await ask(e,q),{ready:r==='p1',verified:P.indexOf(r)+1,derived:r==='p1'?1:0});
   if(variant==='duplicate'&&r==='p0'){phase='duplicate';await ask(e,q);}
  }
  phase='pre-transform-state';await targetState(false,0);for(const r of P)await proxyState(r,0);
  if(variant==='early-target-issue'){phase='early-target-issue';await ask('p0',{op:'issue',endpoint:'target'});throw diagnostic('unexpected');}
  phase='artifact';const a=await ask('source',{op:'create'});let c=artifact(m,a).cipher;const steps=[];
  for(const r of P){phase='transform';const s=await ask(r,{op:'transform',artifact:a,steps});c=step(m,c,r,s);steps.push(s);}
  phase='pre-certificate-state';check(targetEnvelopes===0&&preCertEnvelopes===0);for(const r of P)await proxyState(r,0);
  if(variant==='uncertified-target-issue'){phase='uncertified-target-issue';await ask('p0',{op:'issue',endpoint:'target',artifact:a,steps});throw diagnostic('unexpected');}
  if(variant==='unauthorized-receive'){
   phase='unauthorized-receive';await ask('target',{op:'receive',artifact:a,steps});throw diagnostic('unexpected');
  }
  phase='transition';
  const command={op:'transition',artifact:a,steps};
  const transition=await ask('owner',command);
  if(variant==='transition-replay'){phase='transition-replay';await ask('owner',command);}
  phase='vote';
  const request={op:'vote',artifact:a,steps,transition},allVotes=[];
  for(const r of V){
   allVotes.push(await ask(r,request));
   if(r==='v0'&&variant==='validator-replay'){phase='validator-replay';await ask(r,request);}
  }
  phase='certificate';
  const clean={authorization:transition,votes:allVotes.slice(0,3)};
  const checked=certified(m,a,steps,clean);eq(checked.final,c);
  const alternate={authorization:transition,votes:allVotes.slice(1,4)};
  eq(certified(m,a,steps,alternate).tip,checked.tip);
  check(targetEnvelopes===0&&preCertEnvelopes===0);certifiedParent=true;
  const certificate=structuredClone(clean),votes=certificate.votes;
  if(variant==='missing-votes')votes.pop();
  if(variant==='duplicate-votes')votes[2]=structuredClone(votes[0]);
  if(variant==='unknown-vote')votes[2].id='v4';
  if(variant==='corrupted-signature'){
   const sig=votes[2].signature;votes[2].signature=(sig[0]==='0'?'1':'0')+sig.slice(1);
  }
  const input={artifact:a,steps,certificate:clean};
  if(foreignCertificate){
   const foreign=transitionShape(foreignCertificate.authorization).proposal;
   check(foreign.workId!==transition.proposal.workId&&foreign.config!==transition.proposal.config);
   check(foreign.evidence!==transition.proposal.evidence&&foreign.ciphertext!==transition.proposal.ciphertext);
  }
  const issue={op:'issue',endpoint:'target',artifact:a,steps,certificate:variant==='certificate-substitution'?foreignCertificate:certificate};
  const invalidProxy=['missing-votes','duplicate-votes','unknown-vote','corrupted-signature','certificate-substitution'].includes(variant);
  if(invalidProxy){phase='proxy-release';await ask('p0',issue);throw diagnostic('unexpected');}
  const authorizeRelease={op:'authorize-release',...input};
  if(variant==='foreign-target-certificate')authorizeRelease.certificate=foreignCertificate;
  if(variant!=='missing-release-authorization'){
   phase='target-authorization';
   const result=await ask('target',authorizeRelease);
   if(variant==='foreign-target-certificate')throw diagnostic('unexpected');
   eq(result,{tip:checked.tip,ready:false,verified:0,derived:0});
   if(variant==='release-replay'){phase='release-replay';await ask('target',authorizeRelease);throw diagnostic('unexpected');}
  }
  phase='target-state';await targetState(variant!=='missing-release-authorization',0);
  for(const r of P){
   phase='proxy-release';const s=await ask(r,issue);
   check(targetEnvelopes===P.indexOf(r)+1&&preCertEnvelopes===0);
   await proxyState(r,1);
   if(variant==='duplicate-release'&&r==='p0'){phase='duplicate-release';await ask(r,issue);throw diagnostic('unexpected');}
   phase='release-validation';
   if(variant==='wrong-certificate-tip'&&r==='p1'){
    const wrong=s.body.binding.certificateTip;hex(wrong);check(wrong!==checked.tip);envelope(m,s,r,'target',wrong);
   }else envelope(m,s,r,'target',checked.tip);
   const accept={op:'accept',role:r,envelope:s};
   phase='target-accept';const accepted=await ask('target',accept);
   if(variant==='missing-release-authorization'||(r==='p1'&&['wrong-certificate-tip','wrong-target-share'].includes(variant)))throw diagnostic('unexpected');
   eq(accepted,{ready:r==='p1',verified:P.indexOf(r)+1,derived:r==='p1'?1:0});
   if(r==='p0'){
    phase='one-share-state';await targetState(true,1);
    if(variant==='duplicate-target-share'){phase='duplicate-target-share';await ask('target',accept);throw diagnostic('unexpected');}
    if(variant==='missing-target-share'){phase='missing-target-share';await ask('target',{op:'receive',...input});throw diagnostic('unexpected');}
   }
  }
  phase='ready-state';await targetState(true,0,true);check(targetEnvelopes===2&&preCertEnvelopes===0);
  const delivery={op:'receive',...input};
  if(variant==='artifact-substitution')delivery.artifact={...a,body:{...a.body,cipher:flip(a.body.cipher)}};
  if(variant==='step-substitution')delivery.steps=[steps[0],steps[0]];
  if(variant==='swapped-proof')delivery.steps=[...steps].reverse();
  if(variant==='alternate-certificate')delivery.certificate=alternate;
  phase='receive';
  const receipt=await ask('target',delivery);
  if(variant!=='valid')throw diagnostic('unexpected');
  phase='receipt';
  base(m.base);
  const expected={manifest:hash(m),work:b.work,owner:owner.pub,recipient:m.ids.target.ed,challenge:b.challenge,artifactDigest:hash(a),commitment:a.body.commitment,cipherDigest:hash(c),certificateTip:checked.tip,verified:true};
  eq(opened(m.ids.target.ed,'receipt',receipt),expected);
  if(capture){check(variant==='valid');capture.certificate=structuredClone(clean);}
  success=true;return {receipt,recipient:m.ids.target.ed};
 }catch(err){
  const kind=err instanceof Diagnostic?err.kind:err instanceof Rejection?'parent':'internal';
  const reason=(err instanceof Diagnostic||err instanceof Rejection)&&reasons.has(err.reason)?err.reason:'invalid';
  failure=Error('relay rejected at '+phase);
  Object.assign(failure,{kind,reason,phase,targetEnvelopes,preCertEnvelopes});throw failure;
 }finally{
  const status=await Promise.allSettled(Object.values(workers).map(w=>w.close()));
  const clean=status.every(s=>s.status==='fulfilled'&&s.value===true);
  if(success&&!clean)throw diagnostic('transport');
  if(!clean&&failure?.kind==='protocol'){failure.kind='transport';failure.reason='invalid';}
 }
}
if(process.argv[1]&&sameFile(process.argv[1])){
 const args=process.argv.slice(2);
 try{
  if(args.length===2&&args[0]==='--custodian'&&ALL.includes(args[1]))await child(args[1]);
  else if(args.length===2&&args[0]==='--transport-probe'&&['crash','timeout'].includes(args[1]))await child('owner',args[1]);
  else{check(args.length===0);process.stdout.write(line(await run()));}
 }
 catch{process.stderr.write('Relay rejected.\n');process.exitCode=1;}
}
