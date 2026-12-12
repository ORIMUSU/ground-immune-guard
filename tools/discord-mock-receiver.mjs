#!/usr/bin/env node
// discord: a LOCAL mock of a Discord "Execute Webhook" endpoint, for tests and for independent verification to match
// the receiving side against the Guard / Broker records. Binds 127.0.0.1 ONLY (no other address is accepted). Never
// contacts anything. Records EVERY request it receives, one JSON line each, in --log (0600, created exclusively):
//   {v:1, seq, at, method, path_redacted:"/api/webhooks/<id>/<redacted>", webhook_id, token_sha8 (first 8 hex of
//    sha256(token); the token itself is never written), query:{wait,thread_id}, content_type, body_bytes, body_sha256,
//    content, username, attempt_ref (parsed from username "Guard ref <hex>", the link to the Broker journal / Guard
//    send-intent id), allowed_mentions, behaviour, created (did the mock "post" a message?), response:{status,
//    message_id|null, retry_after|null}}
// Link: attempt_ref == first 12 hex of the Guard's send-intent id (= evidence send-intent/send-complete intent_id and
// the Broker journal attempt_id). Several lines with the same attempt_ref = Broker retries (429 / connect).
// --script FILE: JSON array of behaviours applied to request #1, #2, ... (the last one repeats; default "ok"):
//   "ok" | {"status":429,"retry_after":0.05} | {"status":500,"created":true|false} | {"status":404} |
//   {"hang":true,"created":true|false} (never answers) | {"reset":true,"created":true|false} (reads the body, then drops
//   the connection without an answer).
// GET <webhook>/messages/<id>: 200 {id, content} for a message the mock created, else 404. Not logged.
// --ready-file FILE: written atomically once listening: {ready:true, pid, port, base:"http://127.0.0.1:<port>"}.
// Parent-exit: the mock always polls process.ppid and calls stop() when it changes (parent died, reparented
// to init/subreaper). Existing launchers spawn with stdio:'ignore', so stdin is /dev/null and would already
// be at EOF; stdin-EOF exit is therefore NOT the default (it would exit immediately). --exit-on-stdin-eof
// remains for a caller that keeps stdin a pipe. UNVERIFIED at runtime until the next test window.
import {createServer} from 'node:http';
import {parseArgs} from 'node:util';
import {openSync,writeSync,fsyncSync,readFileSync,writeFileSync,renameSync,unlinkSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
const {values}=parseArgs({options:{log:{type:'string'},'ready-file':{type:'string'},script:{type:'string'},port:{type:'string',default:'0'},host:{type:'string',default:'127.0.0.1'},'exit-on-stdin-eof':{type:'boolean',default:false}},strict:true});
const die=(m)=>{process.stderr.write(m+'\n');process.exit(2);};
if(values.host!=='127.0.0.1')die('MOCK_LOOPBACK_ONLY');
for(const k of ['log','ready-file'])if(typeof values[k]!=='string'||!isAbsolute(values[k]))die('MOCK_NEED_ABS_'+k.toUpperCase().replace('-','_'));
const script=values.script?JSON.parse(readFileSync(values.script,'utf8')):['ok'];
const logFd=openSync(values.log,'wx',0o600);
const sha=(b)=>createHash('sha256').update(b).digest('hex');
let seq=0,msgSeq=0n;const BASE_ID=1300000000000000000n;
const PATH_RE=/^\/api(?:\/v\d{1,2})?\/webhooks\/(\d{5,25})\/([^/?#]+)$/;
const log=(o)=>{writeSync(logFd,JSON.stringify(o)+'\n');fsyncSync(logFd);};
const messages=new Map();   // id -> content of every message the mock "posted" (for GET .../messages/<id>)
const GET_RE=/^\/api(?:\/v\d{1,2})?\/webhooks\/(\d{5,25})\/([^/?#]+)\/messages\/(\d{1,25})$/;
const server=createServer((req,res)=>{
  // verify: Discord "Get Webhook Message". A read changes nothing, takes no --script slot and is not written to --log.
  if(req.method==='GET'){const g=GET_RE.exec(new URL(req.url,'http://127.0.0.1').pathname);req.resume();
    if(g&&messages.has(g[3])){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({id:g[3],type:0,content:messages.get(g[3]),webhook_id:g[1]}));}
    else{res.writeHead(404,{'content-type':'application/json'});res.end('{"message":"Unknown Message","code":10008}');}
    return;}
  // conformance: "Edit Webhook Message" — the test changes what the counterparty holds, so verify must read it (MISMATCH).
  // Not a send: takes no --script slot, not written to --log.
  if(req.method==='PATCH'){const g=GET_RE.exec(new URL(req.url,'http://127.0.0.1').pathname);const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{
      let j=null;try{j=JSON.parse(Buffer.concat(cs).toString('utf8'));}catch{}
      if(g&&messages.has(g[3])&&j&&typeof j.content==='string'){messages.set(g[3],j.content);res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({id:g[3],content:j.content}));}
      else{res.writeHead(404,{'content-type':'application/json'});res.end('{"message":"Unknown Message","code":10008}');}});
    return;}
  const n=++seq;const beh=script[Math.min(n,script.length)-1]??'ok';
  const chunks=[];let size=0;
  req.on('data',(c)=>{size+=c.length;if(size<=1<<20)chunks.push(c);});
  req.on('end',()=>{
    const body=Buffer.concat(chunks);let j=null;try{j=JSON.parse(body.toString('utf8'));}catch{}
    const u=new URL(req.url,'http://127.0.0.1');const m=PATH_RE.exec(u.pathname);
    const username=j&&typeof j.username==='string'?j.username:null;
    const ref=username&&/^Guard ref ([0-9a-f]{8,64})$/.exec(username)?.[1]||null;
    const rec={v:1,seq:n,at:new Date().toISOString(),method:req.method,path_redacted:m?u.pathname.replace(m[2],'<redacted>'):'<unmatched>',webhook_id:m?m[1]:null,
      token_sha8:m?sha(m[2]).slice(0,8):null,query:{wait:u.searchParams.get('wait'),thread_id:u.searchParams.get('thread_id')},content_type:req.headers['content-type']??null,
      body_bytes:body.length,body_sha256:sha(body),content:j&&typeof j.content==='string'?j.content:null,username,attempt_ref:ref,allowed_mentions:j?.allowed_mentions??null,
      behaviour:typeof beh==='string'?beh:JSON.stringify(beh)};
    const okShape=req.method==='POST'&&m&&j&&typeof j.content==='string';
    const created=(b)=>{msgSeq++;const id=String(BASE_ID+msgSeq);if(j&&typeof j.content==='string')messages.set(id,j.content);return id;};
    if(beh==='ok'||(!okShape)){
      if(!okShape){rec.created=false;rec.response={status:400,message_id:null,retry_after:null};log(rec);res.writeHead(400,{'content-type':'application/json'});res.end('{"message":"Invalid Form Body","code":50035}');return;}
      const id=created();rec.created=true;rec.response={status:200,message_id:id,retry_after:null};log(rec);
      res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({id,type:0,content:j.content,channel_id:'1300000000000000001',author:{id:m[1],username:username??'mock',bot:true},webhook_id:m[1]}));return;}
    if(beh.status===429){rec.created=false;rec.response={status:429,message_id:null,retry_after:beh.retry_after??1};log(rec);
      res.writeHead(429,{'content-type':'application/json','retry-after':String(Math.ceil(beh.retry_after??1))});res.end(JSON.stringify({message:'You are being rate limited.',retry_after:beh.retry_after??1,global:false}));return;}
    if(beh.status){const c=beh.created===true;const id=c?created():null;rec.created=c;rec.response={status:beh.status,message_id:id,retry_after:null};log(rec);
      res.writeHead(beh.status,{'content-type':'application/json'});res.end(JSON.stringify({message:'mock '+beh.status,code:0}));return;}
    if(beh.hang){const c=beh.created===true;rec.created=c;rec.response={status:null,message_id:c?created():null,retry_after:null,note:'no answer (hang)'};log(rec);return;}
    if(beh.reset){const c=beh.created===true;rec.created=c;rec.response={status:null,message_id:c?created():null,retry_after:null,note:'connection dropped'};log(rec);req.socket.destroy();return;}
    rec.created=false;rec.response={status:500,message_id:null,retry_after:null};log(rec);res.writeHead(500);res.end();
  });
});
server.listen(Number(values.port),'127.0.0.1',()=>{
  const port=server.address().port;const f=values['ready-file'];const tmp=f+'.'+process.pid+'.tmp';
  writeFileSync(tmp,JSON.stringify({ready:true,pid:process.pid,port,base:'http://127.0.0.1:'+port})+'\n',{mode:0o600,flag:'wx'});renameSync(tmp,f);
});
const stop=()=>{try{server.close();}catch{}try{server.closeAllConnections?.();}catch{}try{unlinkSync(values['ready-file']);}catch{}process.exit(0);};
process.on('SIGTERM',stop);process.on('SIGINT',stop);
if(values['exit-on-stdin-eof']){process.stdin.on('end',stop);process.stdin.on('close',stop);process.stdin.on('error',stop);process.stdin.resume();}
// Exit when the parent dies. Always-on ppid poll (not stdin EOF): test/rig.mjs and examples/loopback-demo.mjs
// spawn this with stdio:'ignore', so stdin is /dev/null and is already at EOF -- a default stdin-EOF exit
// would stop the mock immediately and break every current caller (those spawners are not changed here).
// UNVERIFIED at runtime until the next test window.
const parentPid=process.ppid;
setInterval(()=>{if(process.ppid!==parentPid)stop();},500);
