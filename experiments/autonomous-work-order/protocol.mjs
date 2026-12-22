import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { plan } from "./capacity.mjs";

const check = (condition, why) => { if (!condition) throw new Error(why); };
const uint = x => Number.isSafeInteger(x) && x >= 0 && x <= 1e9;
const id = x => typeof x === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(x);
const hex = x => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const bytes = a => Buffer.from(JSON.stringify(a));
const digest = a => createHash("sha256").update(bytes(a)).digest("hex");
const signed = (key,payload) => sign(null,bytes(payload),key).toString("hex");
const validSignature = (key,payload,signature) =>
  typeof signature === "string" && /^[a-f0-9]{128}$/.test(signature) &&
  verify(null,bytes(payload),key,Buffer.from(signature,"hex"));

// Fixed protocol; no untrusted free-form policy or code execution.
export const INPUT_RULE = "sum-nonnegative-integers-v1";
export function sourceHash(input) {
  check(Array.isArray(input) && input.length <= 1000 && input.every(uint),"invalid source");
  return digest(["source-v1",input]);
}
export function readSum(input) { sourceHash(input); return input.reduce((a,b)=>a+b,0); }
const mandate = o => ["work-order-v1",o.id,o.owner,o.worker,o.verifier,o.rule,o.sourceHash,
  o.workerFee,o.computeBudget,o.expiresAt,o.compute.model,o.compute.image,o.compute.region,
  o.compute.tokens,o.compute.minTokensPerSecond,o.compute.maxP95FirstTokenMs,o.compute.deadline];
const receipt = (orderHash,result) => ["worker-result-v1",orderHash,result];
const acceptance = (orderHash,result) => ["acceptance-v1",orderHash,result,true];
export const signMandate = (key,o) => signed(key,mandate(o));
export const signDelivery = (key,orderHash,result) => signed(key,receipt(orderHash,result));
export function verifyAndSign(key,orderHash,input,result,expectedSourceHash) {
  check(sourceHash(input)===expectedSourceHash && readSum(input)===result,"acceptance failed");
  return signed(key,acceptance(orderHash,result));
}
export class Ledger {
  #db; #keys; #owner;
  constructor(path, owner, keys, initialPaperMicros) {
    check(id(owner) && uint(initialPaperMicros),"invalid ledger");
    this.#owner=owner;
    this.#keys=new Map(Object.entries(keys).map(([name,key])=>[name,key.type==="public"?key:createPublicKey(key)]));
    const identities=[...this.#keys.values()].map(k=>k.export({type:"spki",format:"der"}).toString("hex"));
    check(this.#keys.has(owner)&&identities.length===new Set(identities).size,"principal keys must be distinct");
    this.#db=new DatabaseSync(path);
    this.#db.exec(`PRAGMA busy_timeout=2000;
       CREATE TABLE IF NOT EXISTS wallet (id TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance>=0));
       CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, hash TEXT UNIQUE NOT NULL,
          payload TEXT NOT NULL, src TEXT NOT NULL, compute_cluster TEXT NOT NULL,
          compute_cost INTEGER NOT NULL, worker_fee INTEGER NOT NULL, state TEXT NOT NULL
          CHECK(state IN ('reserved','settled')), result INTEGER);
       CREATE TABLE IF NOT EXISTS credits (order_id TEXT NOT NULL, role TEXT NOT NULL,
          principal TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>=0),
          PRIMARY KEY(order_id,role));
       CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, keys TEXT NOT NULL);
    `);
    const keyHash=digest([...this.#keys].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([n,k])=>[n,k.export({type:"spki",format:"der"}).toString("hex")]));
    this.#transaction(()=>{
      this.#db.prepare("INSERT OR IGNORE INTO config VALUES (1,?,?)").run(owner,keyHash);
      const stored=this.#db.prepare("SELECT owner, keys FROM config WHERE id=1").get();
      check(stored.owner===owner && stored.keys===keyHash,"ledger identity changed");
      this.#db.prepare("INSERT OR IGNORE INTO wallet VALUES (?,?)").run(owner,initialPaperMicros);
    });
  }
  #transaction(fn) {
    this.#db.exec("BEGIN IMMEDIATE");
    try { const r=fn();this.#db.exec("COMMIT");return r; }
    catch(e){this.#db.exec("ROLLBACK");throw e;}
  }
  reserve(o,signature,input,offers,now) {
    check(id(o.id)&&o.owner===this.#owner&&id(o.worker)&&id(o.verifier)&&
      new Set([o.owner,o.worker,o.verifier]).size===3 &&
      this.#keys.has(o.worker)&&this.#keys.has(o.verifier)&&o.rule===INPUT_RULE&&
      hex(o.sourceHash)&&sourceHash(input)===o.sourceHash&&uint(o.workerFee)&&uint(o.computeBudget)&&
      Number.isSafeInteger(now)&&Number.isSafeInteger(o.expiresAt)&&o.expiresAt>now&&
      o.compute.deadline<=o.expiresAt,
      "invalid mandate");
    const payload=mandate(o),h=digest(payload);
    check(validSignature(this.#keys.get(o.owner),payload,signature),"mandate signature rejected");
    return this.#transaction(()=>{
      const old=this.#db.prepare("SELECT hash,state,compute_cluster,compute_cost FROM orders WHERE id=?").get(o.id);
      if(old){check(old.hash===h,"conflicting order replay");return {orderHash:h,state:old.state,cluster:old.compute_cluster,computeCost:old.compute_cost};}
      // Validate the complete fixture first, before subtracting active reservations.
      plan({now,offers,jobs:[]});
      const used=new Map(this.#db.prepare("SELECT compute_cluster AS cluster, COUNT(*) AS n FROM orders WHERE state='reserved' GROUP BY compute_cluster").all().map(r=>[r.cluster,r.n]));
      const available=offers.map(x=>({...x,slots:x.slots-(used.get(x.cluster)||0)})).filter(x=>x.slots>0);
      const q=plan({now,offers:available,jobs:[{...o.compute,id:o.id,budgetMicros:o.computeBudget}]});
      check(q.assigned.length===1,"no compatible compute");
      const fit=q.assigned[0],total=o.workerFee+fit.estimatedCostMicros;
      const spent=this.#db.prepare("UPDATE wallet SET balance=balance-? WHERE id=? AND balance>=?").run(total,o.owner,total);
      check(spent.changes===1,"insufficient paper budget");
      this.#db.prepare("INSERT INTO orders VALUES (?,?,?,?,?,?,?,'reserved',NULL)").run(o.id,h,JSON.stringify(payload),JSON.stringify(input),fit.cluster,fit.estimatedCostMicros,o.workerFee);
      return {orderHash:h,state:"reserved",cluster:fit.cluster,computeCost:fit.estimatedCostMicros};
    });
  }
  settle(orderId,result,deliverySig,verifierSig,now) {
    check(id(orderId)&&Number.isSafeInteger(result)&&result>=0&&Number.isSafeInteger(now),"invalid result");
    return this.#transaction(()=>{
      const row=this.#db.prepare("SELECT * FROM orders WHERE id=?").get(orderId);
      check(row,"unknown order");
      const [, , owner,worker,verifier,rule,hash, , , expiresAt]=JSON.parse(row.payload);
      check(rule===INPUT_RULE&&validSignature(this.#keys.get(worker),receipt(row.hash,result),deliverySig),"delivery signature rejected");
      check(validSignature(this.#keys.get(verifier),acceptance(row.hash,result),verifierSig),"acceptance signature rejected");
      check(sourceHash(JSON.parse(row.src))===hash&&readSum(JSON.parse(row.src))===result,"independent arithmetic failed");
      if(row.state==="settled"){check(row.result===result,"settlement conflict");return {state:"settled",replay:true};}
      check(now<expiresAt,"mandate expired; remains reserved for manual reconciliation");
      this.#db.prepare("INSERT INTO credits VALUES (?,?,?,?)").run(orderId,"worker",worker,row.worker_fee);
      this.#db.prepare("INSERT INTO credits VALUES (?,?,?,?)").run(orderId,"compute",row.compute_cluster,row.compute_cost);
      this.#db.prepare("UPDATE orders SET state='settled',result=? WHERE id=?").run(result,orderId);
      return {state:"settled",replay:false};
    });
  }
  summary(){
    return {available:this.#db.prepare("SELECT balance FROM wallet WHERE id=?").get(this.#owner).balance,
      reserved:this.#db.prepare("SELECT COALESCE(SUM(compute_cost+worker_fee),0) AS n FROM orders WHERE state='reserved'").get().n,
      credits:this.#db.prepare("SELECT role,principal,amount FROM credits ORDER BY order_id,role").all()};
  }
  close(){this.#db.close();}
}
