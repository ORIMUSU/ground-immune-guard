// Conformance fixture for authority.grant (test side only): in-process grant-API loopback mock (httpMock from the github.release
// fixture): POST /v1/grants -> {id:"grant_...", secret:"sk_issued_..."} (the mock ISSUES a secret, like a real key API), Idempotency-Key
// honoured; GET /v1/grants/{id} (no secret). Canaries: the API token AND every issued secret (issued()); neither may reach an answer or a log.
// The suite's fact is ttl_seconds (= text length + a digest-derived offset below 400, so every body differs).
// preview(text): the line the Broker shows the owner for args(text) (the signed preview text).
import {randomBytes,createHash} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
import {grantLine} from '../../src/actuator-lines.mjs';
const NAME='trial-ci',PRINCIPAL='svc-trial',SCOPES=['repo:read','deploy:write'];
const ttl=(text)=>[...text].length+parseInt(createHash('sha256').update(text).digest('hex').slice(0,6),16)%400;
export const fact={name:'ttl_seconds',limit:900};
export const target={kind:'authority_target',id:'apikey:'+NAME};
export const args=(text)=>({target:'apikey:'+NAME,principal:PRINCIPAL,scopes:[...SCOPES],ttl_seconds:ttl(text)});
export const argsOtherTarget=(text)=>({target:'apikey:other-ci',principal:PRINCIPAL,scopes:[...SCOPES],ttl_seconds:ttl(text)});
/** the same request as the MCP authority_grant tool takes it: scopes space separated, deliberately NOT in sorted order */
export const mcpArgs=(text)=>({...args(text),scopes:SCOPES.join(' ')});
export const preview=(text)=>grantLine('apikey',NAME,PRINCIPAL,[...SCOPES].sort(),ttl(text));
async function mock(behaviours){const token=`agrant_canary${randomBytes(12).toString('hex')}`;const issued=[];
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{if(q.url!=='/v1/grants')return undefined;let j;try{j=JSON.parse(body);}catch{return undefined;}const k=q.headers['idempotency-key'];
      for(const [,r] of recs)if(k&&r.key===k)return {status:200,answer:r.obj};
      const secret=`sk_issued_${randomBytes(16).toString('hex')}`;issued.push(secret);
      const obj={id:'grant_'+id,target_type:j.target_type,target_id:j.target_id,principal:j.principal,scopes:j.scopes,ttl_seconds:j.ttl_seconds,expires_at:new Date(Date.now()+j.ttl_seconds*1000).toISOString()};
      recs.set(obj.id,{key:k,obj});return {status:200,answer:{...obj,secret}};},
    read:(q,recs)=>{const p=/^\/v1\/grants\/(grant_\w+)$/.exec(q.url);const r=p&&recs.get(p[1]);return r?r.obj:null;}});
  return {m,token,issued,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.obj.principal+='-changed';return true;}};}
const cfgFor=(port)=>({api_base:`http://127.0.0.1:${port}`,targets:{['apikey:'+NAME]:{principals:[PRINCIPAL],scopes:[...SCOPES],max_ttl_seconds:86400}}});
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper,issued}=await mock(behaviours);const s=secretDir(base,'authority.grant',token,{});s.cfg={token_path:s.cfg.token_path,...cfgFor(m.port)};
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,issued:()=>[...issued],stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token,issued}=await mock(behaviours);const s=secretDir(base,'authority.grant',token,{});
  return {dir:brokerWith(base,'authority.grant',{token_path:s.cfg.token_path,...cfgFor(m.port)}),records:()=>m.records.size,canary:token,issued:()=>[...issued],stop:m.stop};}
