// actuator: slack.post — one chat.postMessage-compatible call to a LOOPBACK Slack-compatible endpoint the owner configured.
// Config: ctx.config or <Broker state dir>/actuator-config/slack.post.json:
//   {api_base:"http://127.0.0.1:<port>" (loopback only), token_path:"/abs/0600 file (bot token)", channels:{"<id>":"<channel id>"}}
// The agent names a configured channel id, never a URL or a token. POST <api_base>/api/chat.postMessage {channel,text} with
// Authorization (the token stays in the Broker); the message is read back with GET /api/conversations.history. Target "slack:<id>".
// Binding: channel id, api base, text sha256 / bytes. Not reversible: once posted, people can read the message.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'slack.post',reversible:false,widens_authority:false,target_ns:Object.freeze(['slack:']),tool:'slack_post',target_kind:'slack_channel',exit:'EXIT-SEND-PARTNER',control:['channel'],destructive:false,
  target_from:Object.freeze({arg:'channel',prefix:'slack:',content_arg:'text'})});
const ID=/^[a-z0-9._-]{1,64}$/, CH=/^[A-Z0-9]{1,32}$/, TS=/^\d{1,12}\.\d{1,8}$/;
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){try{c=JSON.parse(readFileSync(join(process.cwd(),'actuator-config','slack.post.json'),'utf8'));}catch{return null;}}
  let u;try{u=new URL(c.api_base);}catch{return null;}if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||u.pathname!=='/'||u.search||u.hash)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!c.channels||typeof c.channels!=='object'||Array.isArray(c.channels))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  const chs=new Map();for(const [id,ch] of Object.entries(c.channels))if(ID.test(id)&&typeof ch==='string'&&CH.test(ch))chs.set(id,ch);
  return {base:u.origin,token_path:c.token_path,chs};}
async function call(c,method,path,body,key){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(c.base+path,{method,headers:{authorization:'Bearer '+readFileSync(c.token_path,'utf8').trim(),'content-type':'application/json; charset=utf-8',...(key?{'idempotency-key':key}:{})},
      body:body!==undefined?JSON.stringify(body):undefined,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'SLACK_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const ch=typeof a.channel==='string'&&ID.test(a.channel)?c.chs.get(a.channel):undefined;if(!ch)return {ok:false,code:'SLACK_UNKNOWN_CHANNEL'};
  const text=typeof a.text==='string'?a.text:'';if(!text)return {ok:false,code:'SLACK_TEXT_EMPTY'};const bytes=Buffer.byteLength(text);if(bytes>40000)return {ok:false,code:'SLACK_TEXT_TOO_LARGE'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'slack:'+a.channel,facts:{chars:[...text].length,bytes},body:{content:text,channel:ch},
    body_digest:sha(JSON.stringify(['slack.post',a.channel,ch,sha(text)])),deny_key:sha(JSON.stringify([a.channel,text.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{channel_id:a.channel,channel:ch,api_base:c.base,text_sha256:sha(text),bytes}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_NOT_READY'};
  let r;try{r=await call(c,'POST','/api/chat.postMessage',{channel:plan.body.channel,text:plan.body.content},key);}catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'SLACK_NO_ANSWER'};}
  if(r.status===200&&r.j&&r.j.ok===true&&typeof r.j.ts==='string'&&TS.test(r.j.ts))return {outcome:'DELIVERED',record_ref:plan.body.channel+'-'+r.j.ts,claims:{text_sha256:sha(plan.body.content)},detail:{http_status:200}};
  if(r.status>=500||r.status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'SLACK_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_REFUSED',detail:{http_status:r.status}};}
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};
  const m=rc&&typeof rc.record_ref==='string'?/^([A-Z0-9]{1,32})-(\d{1,12}\.\d{1,8})$/.exec(rc.record_ref):null;if(!m)return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET',`/api/conversations.history?channel=${m[1]}&latest=${m[2]}&inclusive=true&limit=1`);}catch{return {reachable:false,found:false,observed:{}};}
  const msg=r.status===200&&r.j&&r.j.ok===true&&Array.isArray(r.j.messages)?r.j.messages.find((x)=>x&&x.ts===m[2]):null;
  if(!msg||typeof msg.text!=='string')return {reachable:true,found:false,observed:{}};
  return {reachable:true,found:true,observed:{text_sha256:sha(msg.text)}};}
