// r52 discord (DEC-GUARD-0060 part 2): the Guard-side sink for ONE Discord channel reached through the Broker.
// The Guard (and the agent that starts it) never hold the Webhook URL: this sink names only the destination id (e.g.
// "discord:trial") and sends {dest_id, content, attempt_id} over its OWN Broker channel (openBrokerChannel: not the
// evidence client, so a slow webhook call cannot latch HMACs). The Guard passes the r48 send-intent id as attempt_id.
// Results (createGuard({sinks:{send}}) contract: synchronous {ok, reason?, receipt?}):
//   DELIVERED -> {ok:true, receipt}; OBSERVED -> {ok:false, reason:'OBSERVE_ONLY'}; UNKNOWN_DELIVERY -> {ok:false,
//   reason:'UNKNOWN_DELIVERY'}; NOT_SENT -> {ok:false, reason:<code>}. A lost / timed-out Broker call DURING a send is
//   UNKNOWN_DELIVERY (the Broker may have posted) and latches this sink (every later send: WEBHOOK_CHANNEL_DOWN, not sent).
// receipt fields are codes / numbers / short refs only: attempt_ref, message_id, http_status, tries, wait_ms, mode,
// url_k (HMAC(K,url)[:16] from the Broker), code, duplicate.
import {openBrokerChannel,BROKER_SOCKET_ENV} from './evidence-broker.mjs';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const CODE=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:'WEBHOOK_FAILED';
export const WEBHOOK_SEND_TIMEOUT_MS=30000;   // > the Broker's budget (<= 25 s), so a normal 429 wait never looks lost
export function createDiscordWebhookSink({destId,brokerSocket=process.env[BROKER_SOCKET_ENV],timeoutMs=WEBHOOK_SEND_TIMEOUT_MS}={}){
  if(typeof destId!=='string'||!destId)throw fail('WEBHOOK_DEST_ID_BAD');
  let ch;try{ch=openBrokerChannel(brokerSocket,{timeoutMs,firstOp:{op:'webhook_health'}});}catch(e){throw Object.assign(fail('WEBHOOK_NOT_READY'),{cause_code:e.code??null,firstContact:e.firstContact??null});}
  const h=ch.first;
  if(!h||h.ok!==true||h.ready!==true||h.dest_id!==destId){ch.close();throw Object.assign(fail('WEBHOOK_NOT_READY'),{cause_code:h&&h.ok===false?CODE(h.error):(h&&h.dest_id!==destId?'WEBHOOK_DEST_MISMATCH':'WEBHOOK_NOT_READY')});}
  let latched=false;
  const local={answers:[],handoffs:[]};
  const receiptOf=(r,aid)=>({attempt_ref:typeof r.attempt_ref==='string'?r.attempt_ref:aid.slice(0,12),message_id:typeof r.message_id==='string'&&/^\d{1,25}$/.test(r.message_id)?r.message_id:null,
    http_status:Number.isInteger(r.http_status)?r.http_status:null,tries:Number.isInteger(r.tries)?r.tries:0,wait_ms:Number.isInteger(r.wait_ms)?r.wait_ms:0,
    mode:r.mode==='observe'||r.mode==='enforce'?r.mode:null,url_k:typeof r.url_k==='string'&&/^[0-9a-f]{16}$/.test(r.url_k)?r.url_k:null,code:r.code?CODE(r.code):null,duplicate:r.duplicate===true});
  function send(req){
    const ch_=req?.channel;
    if(ch_==='answer'){local.answers.push(req.payload);return {ok:true};}     // Guard-internal results to the agent, not a send
    if(ch_==='handoff'){local.handoffs.push(req.payload);return {ok:true};}
    if(ch_!=='partner'||req?.recipient?.id!==destId)return {ok:false,reason:'NO_ROUTE'};   // only the one Discord destination exists
    if(latched)return {ok:false,reason:'WEBHOOK_CHANNEL_DOWN'};
    const aid=req.attempt_id;if(typeof aid!=='string'||!/^[0-9a-f]{16,64}$/.test(aid))return {ok:false,reason:'WEBHOOK_NO_ATTEMPT_ID'};
    if(Array.isArray(req.payload?.files)&&req.payload.files.length)return {ok:false,reason:'WEBHOOK_FILES_UNSUPPORTED'};
    let r;
    try{r=ch.rpc({op:'webhook_send',dest_id:destId,content:String(req.payload?.text??''),attempt_id:aid},timeoutMs);}
    catch{latched=true;return {ok:false,reason:'UNKNOWN_DELIVERY',receipt:{...receiptOf({},aid),code:'WEBHOOK_CHANNEL_LOST'}};}
    if(!r||r.ok!==true)return {ok:false,reason:CODE(r?.error)};   // refused by the Broker before any send
    const receipt=receiptOf(r,aid);
    if(r.outcome==='DELIVERED')return {ok:true,receipt};
    if(r.outcome==='OBSERVED')return {ok:false,reason:'OBSERVE_ONLY',receipt};
    if(r.outcome==='UNKNOWN_DELIVERY')return {ok:false,reason:'UNKNOWN_DELIVERY',receipt};
    return {ok:false,reason:CODE(r.code??'WEBHOOK_NOT_SENT'),receipt};
  }
  return Object.freeze({send,health:h,local,get latched(){return latched;},close:()=>ch.close()});
}
