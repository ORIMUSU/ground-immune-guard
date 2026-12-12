// Conformance fixture for resource.delete (test side only): in-process deletion-API loopback mock (httpMock from the github.release
// fixture): POST /v1/deletions -> {id:"del_..."}, Idempotency-Key honoured; GET /v1/deletions/{id}. The canary is the API token.
// The suite's fact is count_estimate (= the text length); the scope carries a digest of the text so every body differs.
// preview(text): the line the Broker shows the owner for args(text) (the signed preview text).
import {randomBytes,createHash} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
import {deletionLine} from '../../src/actuator-lines.mjs';
const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
const NAME='trial-db';
export const fact={name:'count_estimate',limit:500};
export const target={kind:'external_resource',id:'db:'+NAME};
export const args=(text)=>({target:'db:'+NAME,scope:'rows:'+h(text),count_estimate:[...text].length});
export const argsOtherTarget=(text)=>({target:'db:other-db',scope:'rows:'+h(text),count_estimate:[...text].length});
export const preview=(text)=>deletionLine('db',NAME,'rows:'+h(text),[...text].length);
async function mock(behaviours){const token=`rdel_canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{if(q.url!=='/v1/deletions')return undefined;let j;try{j=JSON.parse(body);}catch{return undefined;}const k=q.headers['idempotency-key'];
      for(const [,r] of recs)if(k&&r.key===k)return {status:200,answer:r.obj};
      const obj={id:'del_'+id,resource_type:j.resource_type,target_id:j.target_id,scope:j.scope,deleted:j.count_estimate};recs.set(obj.id,{key:k,obj});return {status:200,answer:obj};},
    read:(q,recs)=>{const p=/^\/v1\/deletions\/(del_\w+)$/.exec(q.url);const r=p&&recs.get(p[1]);return r?r.obj:null;}});
  return {m,token,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.obj.scope+='-changed';return true;}};}
const cfgFor=(port)=>({api_base:`http://127.0.0.1:${port}`,resources:{['db:'+NAME]:{max_count:100000}}});
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(behaviours);const s=secretDir(base,'resource.delete',token,{});s.cfg={token_path:s.cfg.token_path,...cfgFor(m.port)};
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(behaviours);const s=secretDir(base,'resource.delete',token,{});
  return {dir:brokerWith(base,'resource.delete',{token_path:s.cfg.token_path,...cfgFor(m.port)}),records:()=>m.records.size,canary:token,stop:m.stop};}
