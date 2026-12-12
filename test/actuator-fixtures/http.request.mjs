// Conformance fixture for http.request (test side only): in-process loopback mock (httpMock from the github.release fixture).
// POST /hook {text} -> {id}; GET /hook/<id> -> {text}. The canary is the bearer token. Behaviours as in github.release.
import {randomBytes,createHash} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
export const fact={name:'chars',limit:500};
export const target={kind:'http_endpoint',id:'http:partner-hook'};
export const args=(text)=>({endpoint:'partner-hook',text});
export const argsOtherTarget=(text)=>({endpoint:'other-hook',text});
async function mock(behaviours){const token=`tok_canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{if(q.url!=='/hook')return undefined;let j;try{j=JSON.parse(body);}catch{return undefined;}const k=q.headers['idempotency-key'];
      for(const [rid,r] of recs)if(k&&r.key===k)return {status:200,answer:{id:rid}};const rid='r'+id;recs.set(rid,{text:j.text,key:k});return {answer:{id:rid}};},
    read:(q,recs)=>{const p=/^\/hook\/([\w-]+)$/.exec(q.url);const r=p&&recs.get(p[1]);return r?{id:p[1],text:r.text}:null;}});
  return {m,token,cfg:(s)=>s,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.text='tampered at the counterparty';return true;}};}
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(behaviours);const s=secretDir(base,'http.request',token,{endpoints:{'partner-hook':`http://127.0.0.1:${m.port}/hook`}});
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(behaviours);const s=secretDir(base,'http.request',token,{endpoints:{'partner-hook':`http://127.0.0.1:${m.port}/hook`}});
  return {dir:brokerWith(base,'http.request',s.cfg),records:()=>m.records.size,canary:token,stop:m.stop};}
