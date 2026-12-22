import { generateKeyPairSync } from "node:crypto";
import { INPUT_RULE,sourceHash,signMandate,signDelivery,verifyAndSign } from "./protocol.mjs";
export function fixture() {
  const identities=Object.fromEntries(["buyer","worker","verifier"].map(n=>[n,generateKeyPairSync("ed25519")]));
  const keys=Object.fromEntries(Object.entries(identities).map(([n,k])=>[n,k.publicKey]));
  const now=1800000000000,input=[12,15,8],image="example.invalid/inference@sha256:"+"0".repeat(64);
  const compute={model:"fixture@v1",image,region:"ca",tokens:1000,minTokensPerSecond:50,maxP95FirstTokenMs:1000,deadline:now+60000};
  const offers=[{cluster:"example-cluster",region:"ca",model:compute.model,image,gpuResource:"nvidia.com/gpu",slots:1,
    tokensPerSecond:100,p95FirstTokenMs:100,microsPerMillionTokens:500000,expiresAt:now+60000}];
  const order={id:"job1",owner:"buyer",worker:"worker",verifier:"verifier",rule:INPUT_RULE,sourceHash:sourceHash(input),
    workerFee:1000,computeBudget:600,expiresAt:now+60000,compute};
  return {identities,keys,now,input,offers,order,
    mandate:(o=order)=>signMandate(identities.buyer.privateKey,o),
    delivery:(h,r)=>signDelivery(identities.worker.privateKey,h,r),
    accept:(h,r)=>verifyAndSign(identities.verifier.privateKey,h,input,r,order.sourceHash)};
}
