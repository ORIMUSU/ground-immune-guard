#!/usr/bin/env node
// DEMO-ONLY MCP shell launcher, started by examples/mcp-loopback-demo.mjs (never by an MCP client). It runs the SAME launcher core as
// bin/guard-mcp.mjs (src/mcp/launcher-core.mjs: config -> guard_host_uids -> owner-clear verifier -> guard_wiring -> lock -> stores -> Guard ->
// pinned tool table -> MCP server on stdio) with ONE difference: the files that production requires to be owned by root are owned by YOU here
// (rootUid = your uid), and the Guard is in test mode. bin/guard-mcp.mjs itself refuses such a config (that needs root-owned files: see
// docs/MCP-QUICKSTART.md "From the demo to a 2-user Broker").
// It also opens a demo owner channel on fd 3 (a pipe from the demo, never reachable from MCP): {"op":"pending"} -> the pending cards (nonce +
// the statement the owner signs); {"op":"approve","nonce","sig"} -> the launcher's trusted approveAndRecord. In production the owner approves
// outside the agent's reach; this channel only stands in for that so the demo can show the whole flow in one command.
import {Socket} from 'node:net';
import {createInterface} from 'node:readline';
import {pathToFileURL} from 'node:url';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {startShellCore} from '../src/mcp/launcher-core.mjs';
import {attachStdio} from '../src/mcp/transport.mjs';
import {startupCore} from '../src/mcp/config-core.mjs';
import {hostUidsStartup} from '../src/mcp/host-uids.mjs';
import {loadGuardWiring} from '../src/mcp/guard-wiring.mjs';
if(process.env.IMMUNE_MCP_DEMO!=='1'){process.stderr.write('DEMO_ONLY: this launcher is started by examples/mcp-loopback-demo.mjs.\nNext step: run  node examples/mcp-loopback-demo.mjs  (for a real setup use bin/guard-mcp.mjs, see docs/MCP-QUICKSTART.md)\n');process.exit(2);}
const uid=process.getuid();
const env={loadConfig:(p)=>startupCore(p,{ownerUid:uid,fileOwnerUid:uid,ancestorUids:[uid,0],afterLstat:null,rootUid:uid}),hostUids:hostUidsStartup,ownerUid:uid,
  now:Date.now,rootUid:uid,createGuard:null,wireGuard:(w)=>loadGuardWiring(w,{rootUid:uid,requireProdGuard:false}),warn:(l)=>process.stderr.write(l)};
const r=await startShellCore(process.argv.slice(2),env);
if(!r.ok){process.stderr.write(r.stderr);process.exitCode=r.rc;process.exit(r.rc);}
const s=r.session;const host=await import(pathToFileURL(join(dirname(fileURLToPath(import.meta.url)),'mcp-demo-host.mjs')).href);
let done=false;
const finish=(rc,code)=>{if(done)return;done=true;try{t.close();}catch{}try{s.close();}catch{}if(code)process.stderr.write(code+'\n');process.exitCode=rc;try{process.stdin.destroy();}catch{}try{ctlOut.end();}catch{}try{ctlIn.destroy();}catch{}setTimeout(()=>process.exit(rc),50).unref();};
const t=attachStdio({server:s.server,input:process.stdin,output:process.stdout,onClosed:()=>finish(s.stopped()?2:0,s.stopped())});
s.onStop((code)=>setImmediate(()=>finish(2,code)));
for(const sig of ['SIGTERM','SIGINT'])process.once(sig,()=>finish(0,null));
process.stdin.once('end',()=>setTimeout(()=>finish(s.stopped()?2:0,s.stopped()),100));   // the client closed stdin: end the session (rc 0)
const ctl=new Socket({fd:3,readable:true,writable:true});ctl.on('error',()=>{});const ctlIn=ctl,ctlOut=ctl;   // the demo owner channel (a pipe from the demo)
createInterface({input:ctlIn}).on('line',async(line)=>{let m;try{m=JSON.parse(line);}catch{return;}
  const g=host.handles.at(-1)?.guard;let out;
  try{
    if(m.op==='pending')out={cards:g?g.pendingList().map((p)=>({nonce:p.nonce,statement:p.statement})):[]};
    else if(m.op==='approve'){const p=g&&g.pendingList().find((x)=>x.nonce===m.nonce);
      out=await s.approveAndRecord(m.nonce,m.sig,{screenSha:p?createHash('sha256').update(Buffer.from(p.statement)).digest('hex'):'0'.repeat(64)});}
    else out={ok:false,code:'DEMO_OP_UNKNOWN'};
  }catch{out={ok:false,code:'DEMO_OP_FAILED'};}
  if(!ctl.destroyed&&ctl.writable)ctlOut.write(JSON.stringify({id:m.id,...out})+'\n');});
