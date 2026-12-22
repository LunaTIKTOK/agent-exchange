import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync,rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Ledger,signDelivery,signMandate,verifyAndSign } from "./protocol.mjs";
import { fixture } from "./fixtures.mjs";
function harness(t, balance=5000,path=":memory:"){
 const f=fixture();const l=new Ledger(path,"buyer",f.keys,balance);t.after(()=>l.close());
 return {...f,l,r:(o=f.order,signature=f.mandate(o))=>l.reserve(o,signature,f.input,f.offers,f.now)};
}
function finish(f,h){return f.l.settle(f.order.id,35,f.delivery(h,35),f.accept(h,35),f.now+12000);}
test("budget conservation and one settlement",t=>{
 const f=harness(t),r=f.r();
 assert.equal(f.l.summary().reserved,1500);
 assert.deepEqual(finish(f,r.orderHash),{state:"settled",replay:false});
 assert.deepEqual(finish(f,r.orderHash),{state:"settled",replay:true});
 const s=f.l.summary();assert.equal(s.available,3500);assert.equal(s.reserved,0);
 assert.equal(s.credits.reduce((a,x)=>a+x.amount,0),1500);assert.equal(s.credits.length,2);
});
test("conflicting replay and tampered amount denied",t=>{
 const f=harness(t),original=f.mandate();f.r();
 assert.throws(()=>f.r({...f.order,workerFee:2000},original),/signature/);
 assert.throws(()=>f.r({...f.order,workerFee:2000}),/conflicting/);
 assert.equal(f.r().state,"reserved");assert.equal(f.l.summary().reserved,1500);
});
test("independent verifier denies wrong answer",t=>{
 const f=harness(t),r=f.r();
 assert.throws(()=>f.accept(r.orderHash,36),/acceptance failed/);
 assert.throws(()=>f.l.settle(f.order.id,36,f.delivery(r.orderHash,36),f.accept(r.orderHash,35),f.now),/signature/);
 assert.equal(f.l.summary().credits.length,0);
});
test("worker cannot impersonate verifier",t=>{
 const f=harness(t),r=f.r();
 const forged=verifyAndSign(f.identities.worker.privateKey,r.orderHash,f.input,35,f.order.sourceHash);
 assert.throws(()=>f.l.settle(f.order.id,35,f.delivery(r.orderHash,35),forged,f.now),/signature/);
});
test("receipt from another order denied",t=>{
 const f=harness(t),r=f.r(),other="0".repeat(64);
 assert.throws(()=>f.l.settle(f.order.id,35,f.delivery(other,35),f.accept(other,35),f.now),/signature/);
});
test("insufficient budget causes no reservation",t=>{
 const f=harness(t,1499);assert.throws(()=>f.r(),/insufficient/);assert.equal(f.l.summary().reserved,0);assert.equal(f.l.summary().available,1499);
});
test("active synthetic slot cannot be reserved twice",t=>{
 const f=harness(t);f.r();assert.throws(()=>f.r({...f.order,id:"job2"}),/compatible/);
 assert.equal(f.l.summary().reserved,1500);
});
test("expired unsettled order stays reserved without payment",t=>{
 const f=harness(t),r=f.r();assert.throws(()=>f.l.settle(f.order.id,35,f.delivery(r.orderHash,35),f.accept(r.orderHash,35),f.order.expiresAt),/expired/);
 assert.equal(f.l.summary().reserved,1500);
});
test("mismatched source denied",t=>{
 const f=harness(t);assert.throws(()=>f.l.reserve(f.order,f.mandate(),[36],f.offers,f.now),/mandate/);
});
test("same principal key not allowed for distinct roles",()=>{
 const f=fixture();assert.throws(()=>new Ledger(":memory:","buyer",{...f.keys,verifier:f.keys.worker},5000),/distinct/);
});
test("reopen persistent ledger does not refill or duplicate",()=>{
 const f=fixture(),dir=mkdtempSync(join(tmpdir(),"economy-pilot-")),path=join(dir,"paper.db");
 try{
  let l=new Ledger(path,"buyer",f.keys,5000);
  const r=l.reserve(f.order,f.mandate(),f.input,f.offers,f.now);
  l.settle(f.order.id,35,f.delivery(r.orderHash,35),f.accept(r.orderHash,35),f.now+12000);l.close();
  l=new Ledger(path,"buyer",f.keys,9000);
  assert.equal(l.summary().available,3500);
  assert.equal(l.settle(f.order.id,35,f.delivery(r.orderHash,35),f.accept(r.orderHash,35),f.now+12001).replay,true);
  assert.equal(l.summary().credits.length,2);l.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});
