// Conformance fixture for github.release (test side only). Counterparty = an in-process GitHub-compatible mock on 127.0.0.1
// (POST/GET /repos/{o}/{r}/releases[/id]); the canary is the bearer token (it must never reach the agent or a log).
// Behaviours per POST: 'ok' | 'error_created' (release made, 500 answered) | 'error_not_created' | 'hang_created' (made, no answer).
// Also exports httpMock() for the other HTTP fixtures.
import {createServer} from 'node:http';
import {mkdtempSync,chmodSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {brokerDir} from '../rig.mjs';
const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
/** generic loopback mock: route(req,body,rec) decides; records Map id -> object; behaviours consumed per "send" */
export async function httpMock({behaviours,token,isSend,create,read}){
  let n=0,nextId=1000;const records=new Map();const socks=new Set();
  const srv=createServer((req,res)=>{const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{
    const body=Buffer.concat(cs).toString('utf8');
    if(req.headers.authorization!=='Bearer '+token){res.writeHead(401);res.end('{}');return;}
    if(isSend(req)){const beh=behaviours[Math.min(n++,behaviours.length-1)]??'ok';
      if(beh==='error_not_created'){res.writeHead(500);res.end('{}');return;}
      const r=create(req,body,String(nextId++),records);if(!r){res.writeHead(r===null?422:400);res.end('{}');return;}
      if(beh==='hang_created')return;if(beh==='error_created'){res.writeHead(500);res.end('{}');return;}
      res.writeHead(r.status??201,{'content-type':'application/json'});res.end(JSON.stringify(r.answer));return;}
    const g=read(req,records);if(g){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(g));}else{res.writeHead(404);res.end('{}');}});});
  srv.on('connection',(s)=>{socks.add(s);s.on('close',()=>socks.delete(s));});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
  return {port:srv.address().port,records,stop:()=>{srv.close();for(const s of socks)s.destroy();}};
}
export function secretDir(base,kind,token,extra){const d=mkdtempSync(join(base,'fx-'));chmodSync(d,0o700);writeFileSync(join(d,'token'),token+'\n',{mode:0o600});
  return {d,cfg:{token_path:join(d,'token'),...extra}};}
export function brokerWith(base,kind,cfg){const d=brokerDir(base,{port:9});mkdirSync(join(d,'actuator-config'),{mode:0o700});writeFileSync(join(d,'actuator-config',kind+'.json'),JSON.stringify(cfg),{mode:0o600});return d;}
const REPO='orimusu/trial';
export const fact={name:'chars',limit:500};
export const target={kind:'github_repo',id:'github:'+REPO};
export const args=(text)=>({repo:REPO,tag:'v0.0.'+h(text),notes:text});
export const argsOtherTarget=(text)=>({repo:'orimusu/other',tag:'v0.0.'+h(text),notes:text});
async function mock(base,behaviours){const token=`ghp_canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{const p=/^\/repos\/([\w.-]+\/[\w.-]+)\/releases$/.exec(q.url);let j;try{j=JSON.parse(body);}catch{return undefined;}if(!p)return undefined;
      if([...recs.values()].some((x)=>x.repo===p[1]&&x.tag_name===j.tag_name))return null;recs.set(id,{repo:p[1],tag_name:j.tag_name,body:j.body});return {answer:{id:Number(id),tag_name:j.tag_name}};},
    read:(q,recs)=>{const p=/^\/repos\/([\w.-]+\/[\w.-]+)\/releases\/(\d+)$/.exec(q.url);const r=p&&recs.get(p[2]);return r&&r.repo===p[1]?{id:Number(p[2]),tag_name:r.tag_name,body:r.body}:null;}});
  return {m,token,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.body='tampered at the counterparty';return true;}};}
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(base,behaviours);const s=secretDir(base,'github.release',token,{api_base:`http://127.0.0.1:${m.port}`,repos:[REPO]});
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(base,behaviours);const s=secretDir(base,'github.release',token,{api_base:`http://127.0.0.1:${m.port}`,repos:[REPO]});
  return {dir:brokerWith(base,'github.release',s.cfg),records:()=>m.records.size,canary:token,stop:m.stop};}
