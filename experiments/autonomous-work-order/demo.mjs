import { fixture } from "./fixtures.mjs";
import { Ledger,readSum } from "./protocol.mjs";
const f=fixture(),ledger=new Ledger(":memory:","buyer",f.keys,5000);
const reservation=ledger.reserve(f.order,f.mandate(),f.input,f.offers,f.now);
const result=readSum(f.input);
const settlement=ledger.settle(f.order.id,result,f.delivery(reservation.orderHash,result),f.accept(reservation.orderHash,result),f.now+12000);
console.log(JSON.stringify({mode:"synthetic paper microdollars only",reservation,result,settlement,ledger:ledger.summary()},null,2));
ledger.close();
