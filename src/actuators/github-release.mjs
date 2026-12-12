// actuator: github.release against a LOOPBACK GitHub-compatible mock (no real GitHub, no network). Runs inside the Broker.
// Config (owner side): ctx.config or <Broker state dir>/actuator-config/github.release.json:
//   {api_base:"http://127.0.0.1:<port>" (loopback only), token_path:"/abs/0600 file", repos:["owner/name",...]}
// The token never leaves the Broker (Authorization header only). Target "github:<owner/name>" (only configured repos).
// Hash binding: repo, tag, name, sha256 of the notes; the release is created with POST /repos/{repo}/releases and read back by id.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
// tool: its own name github_release. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
export const meta=Object.freeze({op_kind:'github.release',reversible:false,widens_authority:false,target_ns:Object.freeze(['github:']),tool:'github_release',target_kind:'github_repo',exit:'EXIT-SEND-PARTNER',control:['repo'],destructive:false});
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){try{c=JSON.parse(readFileSync(join(process.cwd(),'actuator-config','github.release.json'),'utf8'));}catch{return null;}}
  let u;try{u=new URL(c.api_base);}catch{return null;}if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||u.pathname!=='/')return null;   // loopback mock only
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!Array.isArray(c.repos))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  return {base:u.origin,token_path:c.token_path,repos:new Set(c.repos)};}
const token=(c)=>readFileSync(c.token_path,'utf8').trim();
async function call(c,method,path,body){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(c.base+path,{method,headers:{authorization:'Bearer '+token(c),accept:'application/vnd.github+json','content-type':'application/json'},body:body?JSON.stringify(body):undefined,signal:ac.signal,redirect:'error'});
    let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
const TAG=/^[A-Za-z0-9._-]{1,64}$/;
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GITHUB_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  if(typeof a.repo!=='string'||!c.repos.has(a.repo))return {ok:false,code:'GITHUB_UNKNOWN_REPO'};if(typeof a.tag!=='string'||!TAG.test(a.tag))return {ok:false,code:'GITHUB_TAG_BAD'};
  const notes=typeof a.notes==='string'?a.notes:'';const name=typeof a.name==='string'?a.name.slice(0,128):a.tag;
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'github:'+a.repo,facts:{chars:[...notes].length},body:{content:notes,repo:a.repo,tag:a.tag,name},
    body_digest:sha(JSON.stringify(['release',a.repo,a.tag,name,sha(notes)])),deny_key:sha(JSON.stringify([a.repo,notes.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{repo:a.repo,tag:a.tag,name,notes_sha256:sha(notes),api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'GITHUB_NOT_READY'};const b=plan.body;
  let r;try{r=await call(c,'POST',`/repos/${b.repo}/releases`,{tag_name:b.tag,name:b.name,body:b.content});}
  catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_NO_ANSWER'};}   // the request may have arrived
  if(r.status===201&&r.j&&Number.isInteger(r.j.id))return {outcome:'DELIVERED',record_ref:String(r.j.id),claims:{tag:b.tag,notes_sha256:sha(b.content)},detail:{http_status:201}};
  if(r.status>=500)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:r.status===422?'GITHUB_TAG_EXISTS':'GITHUB_REFUSED',detail:{http_status:r.status}};}
export async function verify(rc,ctx){const c=conf(ctx);if(!c||!rc||typeof rc.record_ref!=='string'||!/^\d{1,20}$/.test(rc.record_ref))return {reachable:!!c,found:false,observed:{}};
  for(const repo of c.repos){let r;try{r=await call(c,'GET',`/repos/${repo}/releases/${rc.record_ref}`);}catch{return {reachable:false,found:false,observed:{}};}
    if(r.status===200&&r.j)return {reachable:true,found:true,observed:{tag:r.j.tag_name,notes_sha256:sha(String(r.j.body??''))}};}
  return {reachable:true,found:false,observed:{}};}
