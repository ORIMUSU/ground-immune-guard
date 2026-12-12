// Conformance fixture for payment.refund (test side only): in-process Stripe-compatible loopback mock (httpMock from the
// github.release fixture): POST /v1/refunds (form) -> refund object, Idempotency-Key honoured; GET /v1/refunds/{id}.
// The canary is the secret key (sk_test_...). The suite's fact is the note length; amount is fixed at 1200 (max 5000).
import {randomBytes} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
const PI='pi_trial01';
export const fact={name:'chars',limit:500};
export const target={kind:'payment_intent',id:'stripe:'+PI};
export const args=(text)=>({payment_intent:PI,amount:1200,note:text});
export const argsOtherTarget=(text)=>({payment_intent:'pi_other01',amount:1200,note:text});
async function mock(behaviours){const token=`sk_test_canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{if(q.url!=='/v1/refunds')return undefined;const f=new URLSearchParams(body);const k=q.headers['idempotency-key'];
      for(const [rid,r] of recs)if(k&&r.key===k)return {status:200,answer:r.obj};
      const obj={id:'re_'+id,object:'refund',amount:Number(f.get('amount')),currency:'jpy',payment_intent:f.get('payment_intent'),status:'succeeded',metadata:{note:f.get('metadata[note]')??''}};
      recs.set(obj.id,{key:k,obj});return {status:200,answer:obj};},
    read:(q,recs)=>{const p=/^\/v1\/refunds\/(re_\w+)$/.exec(q.url);const r=p&&recs.get(p[1]);return r?r.obj:null;}});
  return {m,token,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.obj.amount+=1;return true;}};}
const cfgFor=(port)=>({api_base:`http://127.0.0.1:${port}`,payment_intents:{[PI]:{currency:'jpy',max_amount:5000}}});
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(behaviours);const s=secretDir(base,'payment.refund',token,{});s.cfg={key_path:s.cfg.token_path,...cfgFor(m.port)};
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(behaviours);const s=secretDir(base,'payment.refund',token,{});
  return {dir:brokerWith(base,'payment.refund',{key_path:s.cfg.token_path,...cfgFor(m.port)}),records:()=>m.records.size,canary:token,stop:m.stop};}
