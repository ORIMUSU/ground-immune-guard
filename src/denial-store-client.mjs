// common actuator: the Guard-side view of the Broker's denial store, for createGuard({denialStore}). Synchronous, over
// its own Broker channel (src/evidence-broker.mjs openBrokerChannel). rows() is read once, when the Guard is built.
import {openBrokerChannel,BROKER_SOCKET_ENV} from './evidence-broker.mjs';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
export function createBrokerDenialStore({brokerSocket=process.env[BROKER_SOCKET_ENV],timeoutMs=5000}={}){
  const ch=openBrokerChannel(brokerSocket,{timeoutMs,firstOp:{op:'denial_rows'}});
  const f=ch.first;if(!f||f.ok!==true||!Array.isArray(f.rows)){ch.close();throw fail(f&&f.ok===false&&typeof f.error==='string'?f.error:'DENIAL_STORE_UNAVAILABLE');}
  const initial=f.rows;
  return Object.freeze({
    rows:()=>initial.map((r)=>({...r})),
    append(row){const r=ch.rpc({op:'denial_append',row},timeoutMs);if(!r||r.ok!==true)throw fail(r&&typeof r.error==='string'?r.error:'DENIAL_STORE_UNAVAILABLE');return r;},
    close:()=>ch.close(),
  });
}
