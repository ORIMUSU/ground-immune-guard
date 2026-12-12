// Conformance fixture for slack.post (test side only): in-process Slack-compatible loopback mock (httpMock from the github.release
// fixture): POST /api/chat.postMessage {channel,text} -> {ok,ts}, Idempotency-Key honoured; GET /api/conversations.history.
// The canary is the bot token (it must never reach the agent, an answer or a log).
import {randomBytes} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
const CH_ID='trial-alerts',CH='C0TRIAL01';
export const fact={name:'chars',limit:500};
export const target={kind:'slack_channel',id:'slack:'+CH_ID};
export const args=(text)=>({channel:CH_ID,text});
export const argsOtherTarget=(text)=>({channel:'other-room',text});
async function mock(behaviours){const token=`xoxb-canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{if(q.url!=='/api/chat.postMessage')return undefined;let j;try{j=JSON.parse(body);}catch{return undefined;}const k=q.headers['idempotency-key'];
      for(const [,r] of recs)if(k&&r.key===k)return {status:200,answer:{ok:true,channel:r.channel,ts:r.ts}};
      const ts=`${1700000000+Number(id)}.000100`;recs.set(`${j.channel}-${ts}`,{key:k,channel:j.channel,ts,text:String(j.text)});return {status:200,answer:{ok:true,channel:j.channel,ts}};},
    read:(q,recs)=>{const u=new URL(q.url,'http://127.0.0.1');if(u.pathname!=='/api/conversations.history')return null;const r=recs.get(`${u.searchParams.get('channel')}-${u.searchParams.get('latest')}`);
      return r?{ok:true,messages:[{ts:r.ts,text:r.text}]}:null;}});
  return {m,token,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.text+=' (edited)';return true;}};}
const cfgFor=(port)=>({api_base:`http://127.0.0.1:${port}`,channels:{[CH_ID]:CH}});
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(behaviours);const s=secretDir(base,'slack.post',token,{});s.cfg={token_path:s.cfg.token_path,...cfgFor(m.port)};
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(behaviours);const s=secretDir(base,'slack.post',token,{});
  return {dir:brokerWith(base,'slack.post',{token_path:s.cfg.token_path,...cfgFor(m.port)}),records:()=>m.records.size,canary:token,stop:m.stop};}
