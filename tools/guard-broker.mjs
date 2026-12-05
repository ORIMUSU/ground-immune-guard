#!/usr/bin/env node
// r33 plan D (DEC-GUARD-0056): stand-alone Broker. Runs (optionally) as a dedicated uid.
// r39 cfgonly (founder decision relayed by ATLAS: the "who can read the key" bar is not relaxed):
//   The key path comes ONLY from the config file `guard-broker.json` in the Broker's working directory.
//   - The location is not passed at all: no argv, no env. The launcher sets the working directory
//     (e.g. systemd WorkingDirectory=/var/lib/guard-broker). /proc/<pid>/cwd is guarded like /proc/<pid>/environ
//     (ptrace access: same uid only; with the nondumpable preload, not even that).
//   - The working directory must be owned by this uid with no group/other bits; the file is opened with O_NOFOLLOW
//     and must be a regular file owned by this uid, mode 0600, at most 4 KiB, holding {"evidence_key_path":"/abs/key"}.
//   - The env routes IMMUNE_GUARD_EVIDENCE_KEY_PATH and IMMUNE_GUARD_BROKER_CONFIG are removed: if either is set
//     (any value, even empty) the Broker refuses to start before it reads any config or key.
//   - --evidence-key-path and --config are refused (they would put a path in /proc/<pid>/cmdline).
// Never accepts a key value, never puts key bytes in argv/env/logs, never returns raw HMAC.
// IPC: a Unix socket. Operations: health (key_id only), compare (constant-time match bool), quit.
// HMAC is computed only in this process. r44: the Broker checks no-core / non-dumpable itself (see below).
// r43 sockhard (P4 D(b) enumeration, tightening only):
//   - --socket-mode accepts only 0600 (default) or 0660; anything wider is refused before any config or key is read;
//   - the socket's parent directory must be a real directory (no symlink) owned by this uid or root, not group/other
//     writable (so nobody else can replace the socket path), checked before the key is read;
//   - umask 0177 before listen, so the socket is 0600 from bind (no window at the umask mode before chmod); a failed
//     chmod stops the Broker instead of serving at the bind mode;
//   - compare (the only keyed answer) is limited to the domains the Guard uses and to COMPARE_MAX answers per
//     connection (the connection is closed after that), so the socket is not an unbounded guess oracle;
//   - a connection error (peer reset) is handled per connection and no longer ends the Broker process.
// r44 brokerhmac (ATLAS 11/29 16:47, tightening): the Guard no longer reads K; it asks this Broker for every HMAC.
//   - --serve-guard enables op guard_hmac {domain, raw} -> {mac} (and guard_hmac_many {domain, raws[<=65536]} -> {macs}): HMAC(K, domain, raw) for the Guard's evidence domains
//     only (GUARD_DOMAINS; anything else BAD_DOMAIN). Without --serve-guard it stays HMAC_NOT_EXPORTED as in r43. The key
//     itself is never returned (health still gives key_id only); hmac / mac / digest stay HMAC_NOT_EXPORTED.
//   - no core / not dumpable, checked by the Broker itself before any config or key is read (not left to the launcher):
//     RLIMIT_CORE soft and hard must be 0 (/proc/self/limits) and the process must be non-dumpable (/proc/self is then
//     owned by root). If not, and --preload /abs/libset-nondumpable.so is given, the Broker re-executes itself in place
//     (process.execve, same pid) with that preload, whose constructor sets RLIMIT_CORE 0/0 and PR_SET_DUMPABLE 0; after
//     that (or without --preload) a miss stops the Broker with BROKER_DUMPABLE (rc 2). The preload must be a regular
//     file owned by this uid or root and not group/other writable.
//   - --exit-on-stdin-eof: the Broker stops when its stdin closes (a test parent that dies does not leave it running).
//   - one request line is at most 8 MiB (longer: BAD_JSON and the connection is closed).
// r52 discord (DEC-GUARD-0060 part 2): optional Discord Webhook connector (src/webhook-broker.mjs). The Webhook URL is held
//   ONLY by this process: guard-broker.json may carry "webhook":{dest_id, url_path, mode, observe_until?, trial_expires_at,
//   test_loopback_only, ...}; url_path names a 0600 file owned by this uid (same placement rules as the key). Nothing about
//   the URL is accepted from argv or env, and no answer / log / error carries it (codes and HMAC(K,url)[:16] only).
//   A webhook config that fails (bad URL; in test mode anything but a literal loopback http target) stops the Broker at
//   startup (rc 2, code only). Ops: webhook_health / webhook_send (keyed: allowed peer uids only), webhook_resolve /
//   webhook_unknown / owner_compare (OWNER ONLY: the connecting peer uid must equal this Broker's uid).
//   --ready-file /abs/file: removed at startup, written atomically (0644, no secret: pid, socket, key_id, webhook health)
//   only after the socket listens with its final mode; removed at shutdown. An outside supervisor waits for it.
// r54 asyncpeer (ATLAS, r57v2-1202 follow-up; no rule changes): the SO_PEERCRED helper runs ASYNCHRONOUSLY (spawn +
//   2000 ms kill timer) instead of execFileSync, so a slow / stuck helper no longer stops the event loop for every other
//   connection. Lines of a connection whose peer uid is not settled yet are HELD in arrival order (same 8 MiB bound as one
//   line: over it -> BAD_JSON + close) and answered, in order, once the uid is settled, under the SAME allow / deny rules.
//   Helper failure / non-zero exit / bad output / timeout -> uid unknown -> every keyed answer denied (PEER_UID_UNKNOWN),
//   exactly as before. A closed connection (or a half-closed one with nothing held) kills its pending helper and drops its
//   buffer; a half-closed one WITH held lines gets them answered once the uid settles (<= 2000 ms), then is ended.
//   Metrics (stderr, one JSON object per line, never a raw value, MAC, key, path or uid): {broker_metric:'slow_request',
//   op,domain?,n,ms,queued_ms} when handling one request took >= --metrics-slow-ms (default 100) or it waited that long;
//   {broker_metric:'peer_uid',result,ms,held} when the uid took >= that long or could not be read; {broker_metric:
//   'loop_lag',ms} when the event loop was stalled >= --metrics-lag-ms (default 200; 100 ms tick, unref'd timer).
import {createServer,connect as netConnect} from 'node:net';
import {spawn} from 'node:child_process';
import {parseArgs} from 'node:util';
import {chmodSync,existsSync,unlinkSync,openSync,writeSync,fstatSync,lstatSync,readSync,closeSync,readFileSync,constants as FS} from 'node:fs';
import {isAbsolute,normalize,dirname} from 'node:path';
import {timingSafeEqual} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {loadEvidenceKey,EVIDENCE_KEY_ENV} from '../src/evidence-key.mjs';
import {parseWebhookConfig,createWebhookService} from '../src/webhook-broker.mjs';
import {writeFileSync,renameSync} from 'node:fs';
import {join as pjoin} from 'node:path';

function die(code,msg){process.stderr.write(msg+'\n');process.exit(code);}
const REMOVED_ENV=[EVIDENCE_KEY_ENV,'IMMUNE_GUARD_BROKER_CONFIG'];
for(const k of REMOVED_ENV)if(Object.prototype.hasOwnProperty.call(process.env,k))
  die(2,'BROKER_ENV_ROUTE_REMOVED: '+k+' is set; the key path is read only from ./guard-broker.json (0600) in the working directory');
if(process.argv.slice(2).some(a=>/^--(evidence-key-path|config)(=|$)/.test(a)))
  die(2,'BROKER_KEY_PATH_ARGV_REMOVED: the key path is read only from ./guard-broker.json (0600) in the working directory');
const CONFIG_NAME='guard-broker.json';
const {values}=parseArgs({options:{
  socket:{type:'string'},
  'socket-mode':{type:'string',default:'0600'},
  'serve-guard':{type:'boolean',default:false},
  preload:{type:'string'},
  'exit-on-stdin-eof':{type:'boolean',default:false},
  'peercred-helper':{type:'string'},   // r49: abs path to the SO_PEERCRED helper (compiled src/broker-peercred.c)
  'ready-file':{type:'string'},   // r52: absolute path; written only when ready (see header)
  'metrics-slow-ms':{type:'string',default:'100'},   // r54: slow request / slow peer-uid threshold (stderr JSON)
  'metrics-lag-ms':{type:'string',default:'200'},    // r54: event-loop stall threshold (stderr JSON)
  help:{type:'boolean',short:'h'},
},allowPositionals:false,strict:true});
if(values.help){
  process.stdout.write('Usage: (cwd = Broker-owned 0700 dir holding guard-broker.json 0600) guard-broker --socket /abs/sock\n');
  process.exit(0);
}
const uid=typeof process.getuid==='function'?process.getuid():null;
const msOpt=(n)=>{const raw=String(values[n]);if(!/^[0-9]{1,5}$/.test(raw)||+raw<1||+raw>60000)die(2,'BROKER_METRICS: --'+n+' must be an integer 1..60000');return +raw;};
const SLOW_MS=msOpt('metrics-slow-ms'),LAG_MS=msOpt('metrics-lag-ms');
// r44: no core, not dumpable — checked here, before any config or key is read
const REEXEC_ENV='IMMUNE_GUARD_BROKER_NODUMP_REEXEC';
function coreZero(){
  let t;try{t=readFileSync('/proc/self/limits','utf8');}catch{return false;}
  const l=t.split('\n').find(x=>x.startsWith('Max core file size'));if(!l)return false;
  const f=l.slice('Max core file size'.length).trim().split(/\s+/);return f[0]==='0'&&f[1]==='0';
}
function nonDumpable(){
  if(uid===null||uid===0)return false;   // cannot tell from /proc ownership (and a root Broker is not a supported setup)
  try{return lstatSync('/proc/self/environ').uid===0;}catch{return false;}
}
if(!(coreZero()&&nonDumpable())){
  if(process.env[REEXEC_ENV]==='1')die(2,'BROKER_DUMPABLE: still dumpable or RLIMIT_CORE not 0 after the preload');
  // onboarding: process.execve exists from Node v22.15.0 / v23.11.0; on older Node the re-exec below used to fail with a bare "re-exec failed"
  if(typeof process.execve!=='function')die(2,'BROKER_NODE_TOO_OLD: this Broker needs process.execve (Node >= 22.15.0 or >= 23.11.0); running '+process.version+'. Upgrade Node, or start the Broker already non-dumpable with the preload');
  const so=values.preload;
  if(typeof so!=='string'||!so)die(2,'BROKER_DUMPABLE: RLIMIT_CORE must be 0 and the process non-dumpable; pass --preload /abs/libset-nondumpable.so (or start with it preloaded)');
  if(!isAbsolute(so)||normalize(so)!==so)die(2,'BROKER_PRELOAD: need an absolute path (normalised: no ".." or "//")');
  {let st;try{st=lstatSync(so);}catch(e){die(2,'BROKER_PRELOAD: '+(e.code??'MISSING'));}
    if(st.isSymbolicLink()||!st.isFile())die(2,'BROKER_PRELOAD: not a regular file');
    if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_PRELOAD: not owned by the Broker uid or root');
    if(st.mode&0o022)die(2,'BROKER_PRELOAD: group/other writable');}
  const env={...process.env,LD_PRELOAD:so,[REEXEC_ENV]:'1'};
  try{process.execve(process.execPath,[process.execPath,...process.execArgv,...process.argv.slice(1)],env);}
  catch(e){die(2,'BROKER_DUMPABLE: re-exec failed '+(e.code??''));}
}
function readConfig(){
  let dfd;try{dfd=openSync('.',FS.O_RDONLY|FS.O_DIRECTORY);}catch(e){die(2,'BROKER_CONFIG_DIR: '+(e.code??'OPEN_FAILED'));}
  try{const d=fstatSync(dfd);if(!d.isDirectory())die(2,'BROKER_CONFIG_DIR: not a directory');
    if(uid!==null&&d.uid!==uid)die(2,'BROKER_CONFIG_DIR: not owned by the Broker uid');
    if(d.mode&0o077)die(2,'BROKER_CONFIG_DIR: group/other bits set');}finally{try{closeSync(dfd);}catch{}}
  let fd;try{fd=openSync(CONFIG_NAME,FS.O_RDONLY|FS.O_NOFOLLOW);}catch(e){die(2,'BROKER_CONFIG: '+(e.code??'OPEN_FAILED'));}
  try{
    const st=fstatSync(fd);
    if(!st.isFile())die(2,'BROKER_CONFIG: not a regular file');
    if(uid!==null&&st.uid!==uid)die(2,'BROKER_CONFIG: not owned by the Broker uid');
    if((st.mode&0o777)!==0o600)die(2,'BROKER_CONFIG: mode must be 0600');
    if(st.size>4096)die(2,'BROKER_CONFIG: too large');
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(!r)break;n+=r;}
    let j;try{j=JSON.parse(b.subarray(0,n).toString('utf8'));}catch{die(2,'BROKER_CONFIG: bad JSON');}
    return {keyPath:j&&typeof j.evidence_key_path==='string'?j.evidence_key_path:null,webhook:j&&j.webhook!==undefined?j.webhook:undefined,
      allowedUids:(j&&Array.isArray(j.allowed_uids))?j.allowed_uids.filter(x=>Number.isInteger(x)&&x>=0):[]};
  }finally{try{closeSync(fd);}catch{}}
}
// onboarding: ONE Broker per state directory (its cwd, which also holds webhook-journal.jsonl) and per socket path.
// Before this, a second start silently unlinked the first Broker's socket (and ready file): the first kept running,
// unreachable but still holding the key and webhook URL and answering open connections with its old config, and
// stopping it later deleted the NEW Broker's socket. Now: ./guard-broker.lock (pid + process start time, O_EXCL) and a
// connect probe of the socket path; a second Broker refuses to start (exit 2, BROKER_ALREADY_RUNNING). A lock or socket
// left by a dead Broker (kill -9, power loss) is reclaimed. Unknown / unreadable state refuses to start (fail closed).
const LOCK_NAME='guard-broker.lock';
function procStart(pid){try{const t=readFileSync('/proc/'+pid+'/stat','utf8');return t.slice(t.lastIndexOf(')')+2).split(' ')[19]??null;}catch{return null;}}
function acquireLock(){
  {let dfd;try{dfd=openSync('.',FS.O_RDONLY|FS.O_DIRECTORY);}catch(e){die(2,'BROKER_CONFIG_DIR: '+(e.code??'OPEN_FAILED'));}
   try{const d=fstatSync(dfd);if(uid!==null&&d.uid!==uid)die(2,'BROKER_CONFIG_DIR: not owned by the Broker uid');
     if(d.mode&0o077)die(2,'BROKER_CONFIG_DIR: group/other bits set');}finally{try{closeSync(dfd);}catch{}}}
  for(let attempt=0;attempt<2;attempt++){
    try{const fd=openSync(LOCK_NAME,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);
      try{writeSync(fd,process.pid+' '+(procStart(process.pid)??'?')+'\n');}finally{closeSync(fd);}
      process.on('exit',()=>{try{if(readFileSync(LOCK_NAME,'utf8').startsWith(process.pid+' '))unlinkSync(LOCK_NAME);}catch{}});
      return;}
    catch(e){
      if(e.code!=='EEXIST')die(2,'BROKER_LOCK: '+(e.code??'OPEN_FAILED'));
      let txt='';try{txt=readFileSync(LOCK_NAME,'utf8');}catch(e2){if(e2.code==='ENOENT')continue;die(2,'BROKER_LOCK: '+(e2.code??'READ_FAILED'));}
      const m=/^(\d{1,10}) (\S+)\n?$/.exec(txt);
      if(!m)die(2,'BROKER_LOCK: ./'+LOCK_NAME+' is unreadable; remove it only if no Broker is running in this directory');
      const opid=Number(m[1]);let alive=false;
      try{process.kill(opid,0);alive=true;}catch(e3){alive=e3.code==='EPERM';}
      if(alive&&(m[2]==='?'||procStart(opid)===m[2]))die(2,'BROKER_ALREADY_RUNNING: another Broker (pid '+opid+') holds ./'+LOCK_NAME+' in this state directory');
      try{unlinkSync(LOCK_NAME);}catch(e4){if(e4.code!=='ENOENT')die(2,'BROKER_LOCK: '+(e4.code??'STALE_UNLINK_FAILED'));}   // dead owner: reclaim, then retry once
    }}
  die(2,'BROKER_LOCK: could not acquire ./'+LOCK_NAME);
}
// socket path: refuse a live listener or a non-socket; remove only a stale socket (nobody accepts connections on it)
async function claimSocketPath(p){
  let st;try{st=lstatSync(p);}catch(e){if(e.code==='ENOENT')return;die(2,'BROKER_SOCKET: '+(e.code??'LSTAT_FAILED'));}
  if(!st.isSocket())die(2,'BROKER_SOCKET: '+p+' exists and is not a socket; refusing to remove it');
  const r=await new Promise((res)=>{const c=netConnect(p);const t=setTimeout(()=>{c.destroy();res('TIMEOUT');},1500);
    c.on('connect',()=>{clearTimeout(t);c.destroy();res('LIVE');});c.on('error',(e)=>{clearTimeout(t);res(e.code??'ERROR');});});
  if(r==='LIVE'||r==='TIMEOUT')die(2,'BROKER_ALREADY_RUNNING: a Broker is already listening on '+p+(r==='TIMEOUT'?' (it did not answer a connect within 1.5 s; not removing its socket)':''));
  if(r!=='ECONNREFUSED')die(2,'BROKER_SOCKET: existing socket not reclaimable ('+r+')');
  try{unlinkSync(p);}catch(e){if(e.code!=='ENOENT')die(2,'BROKER_SOCKET: '+(e.code??'STALE_UNLINK_FAILED'));}
}
acquireLock();   // before the ready file is touched: a refused second Broker must not erase the first one's ready file
// r52: the ready file is removed before anything else, so a stale one never signals this start
const READY_FILE=(()=>{const f=values['ready-file'];if(f===undefined)return null;
  if(typeof f!=='string'||!isAbsolute(f)||normalize(f)!==f)die(2,'BROKER_READY_FILE: need an absolute path');
  let st;try{st=lstatSync(dirname(f));}catch(e){die(2,'BROKER_READY_FILE_DIR: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isDirectory())die(2,'BROKER_READY_FILE_DIR: not a directory');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_READY_FILE_DIR: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_READY_FILE_DIR: group/other writable');
  try{unlinkSync(f);}catch(e){if(e.code!=='ENOENT')die(2,'BROKER_READY_FILE: '+(e.code??'UNLINK_FAILED'));}
  return f;})();
const CFG=readConfig();
let WEBHOOK_CFG=null;
if(CFG.webhook!==undefined){try{WEBHOOK_CFG=parseWebhookConfig(CFG.webhook);}catch(e){die(2,'BROKER_WEBHOOK: '+(e.code??'WEBHOOK_CONFIG_BAD'));}}
const keyPath=CFG.keyPath;
// r49 peercred (ATLAS 11/29 19:27, tightening only): answer HMAC / compare only for connecting-peer uids in the
// allow-list from guard-broker.json ('allowed_uids'). DEFAULT (absent / empty) => deny all keyed answers (health
// still gives key_id only). If the peer uid cannot be determined => deny. The uid is read, once per connection, by a
// stand-alone helper (src/broker-peercred.c) that getsockopt(SO_PEERCRED)s the accepted fd (fd 3): the kernel captured
// the peer's uid at connect() time (race-free, not spoofable short of CAP_SETUID). No Node native addon, no npm dep,
// no privilege. Without a valid --peercred-helper the Broker cannot verify the peer and denies every keyed answer.
const ALLOWED_UIDS=new Set(CFG.allowedUids);
const sockPath=values.socket;
if(typeof keyPath!=='string'||!keyPath||!isAbsolute(keyPath)||normalize(keyPath)!==keyPath)
  die(2,'BROKER_KEY_PATH: guard-broker.json must name an absolute evidence_key_path; a key value is not accepted');
if(typeof sockPath!=='string'||!sockPath||!isAbsolute(sockPath)||normalize(sockPath)!==sockPath)
  die(2,'BROKER_SOCKET: need an absolute --socket path (normalised: no ".." or "//")');
// onboarding: a Unix socket path must fit sockaddr_un.sun_path (107 bytes + NUL on Linux). Longer paths used to end in an unhandled
// `listen EINVAL` stack trace; refuse up front with a code instead (same exit code, still before any config or key is read).
if(Buffer.byteLength(sockPath)>107)die(2,'BROKER_SOCKET: path too long ('+Buffer.byteLength(sockPath)+' bytes; the Unix-socket limit is 107). Use a shorter --socket path');
// refuse obviously-wrong argv (a 64-hex "path" used as a value)
if(/^[0-9a-fA-F]{64}$/.test(keyPath))die(2,'BROKER_KEY_PATH: a key value is not accepted');
// r43: socket mode and socket directory are checked before the key is read
const SOCK_MODE=(()=>{const raw=String(values['socket-mode']??'0600');if(raw!=='0600'&&raw!=='600'&&raw!=='0660'&&raw!=='660')die(2,'BROKER_SOCKET_MODE: only 0600 or 0660');return parseInt(raw,8);})();
{let st;try{st=lstatSync(dirname(sockPath));}catch(e){die(2,'BROKER_SOCKET_DIR: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isDirectory())die(2,'BROKER_SOCKET_DIR: not a directory');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_SOCKET_DIR: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_SOCKET_DIR: group/other writable');}
const PEERCRED_HELPER=(()=>{const h=values['peercred-helper'];if(typeof h!=='string'||!h)return null;
  if(!isAbsolute(h)||normalize(h)!==h)die(2,'BROKER_PEERCRED_HELPER: need an absolute path');
  let st;try{st=lstatSync(h);}catch(e){die(2,'BROKER_PEERCRED_HELPER: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isFile())die(2,'BROKER_PEERCRED_HELPER: not a regular file');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_PEERCRED_HELPER: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_PEERCRED_HELPER: group/other writable');
  if(!(st.mode&0o100))die(2,'BROKER_PEERCRED_HELPER: not executable by owner');
  return h;})();
const KEYED_OPS=new Set(['guard_hmac','guard_hmac_many','compare','webhook_health','webhook_send']);
const OWNER_OPS=new Set(['webhook_resolve','webhook_unknown','owner_compare']);   // r52: peer uid must be this Broker's own uid
const OWNER_COMPARE_DOMAINS=new Set(['screensha']);   // r49: the only answers gated by peer uid
// read the connecting peer's uid once, from the accepted socket's fd, via SO_PEERCRED. null = cannot determine -> deny.
// r54: asynchronous. The helper gets its own copy of the accepted fd at spawn (fd 3), so a later fd-number reuse cannot
// point it at another socket. done(uid|null, result) is called at most once; the returned cancel() kills the helper and
// suppresses done (connection closed first).
const PEER_TIMEOUT_MS=2000,PEER_OUT_MAX=256;
function peerUid(c,done){
  if(!PEERCRED_HELPER){done(null,'no-helper');return ()=>{};}
  const fd=c&&c._handle&&typeof c._handle.fd==='number'&&c._handle.fd>=0?c._handle.fd:null;
  if(fd===null){done(null,'no-fd');return ()=>{};}
  let child=null,timer=null,fin=false,out='';
  const end=()=>{fin=true;if(timer){clearTimeout(timer);timer=null;}if(child&&child.exitCode===null&&child.signalCode===null)try{child.kill('SIGKILL');}catch{}};
  const finish=(u,why)=>{if(fin)return;end();done(u,why);};
  try{child=spawn(PEERCRED_HELPER,[],{stdio:['ignore','pipe','ignore',fd]});}catch{finish(null,'spawn');return ()=>{};}
  child.on('error',()=>finish(null,'error'));
  if(!child.stdout){finish(null,'spawn');return ()=>{};}   // r55 B1: EMFILE/ENFILE spawn returns a child with no stdio (error follows): fail closed, never a TypeError
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',(d)=>{out+=d;if(out.length>PEER_OUT_MAX)finish(null,'bad-output');});
  child.on('close',(code)=>{if(code!==0)return finish(null,'exit');
    const parts=out.trim().split(/\s+/);const u=parts.length>=2?Number(parts[1]):NaN;finish(Number.isInteger(u)&&u>=0?u:null,Number.isInteger(u)&&u>=0?'ok':'bad-output');});
  timer=setTimeout(()=>finish(null,'timeout'),PEER_TIMEOUT_MS);
  return ()=>{if(!fin)end();};
}
// r54 metrics: fixed vocabularies only (an unknown op / domain is never echoed)
const METRIC_OPS=new Set(['health','guard_hmac','guard_hmac_many','compare','quit','hmac','mac','digest','webhook_health','webhook_send','webhook_resolve','webhook_unknown','owner_compare']);   // r56: + r52 webhook / owner ops (fixed names)
const metric=(o)=>{try{process.stderr.write(JSON.stringify(o)+'\n');}catch{}};
const COMPARE_DOMAINS=new Set(['secval','secorigin','destid','dest','actionfp','bodyint','decisionfp','hex','newnum','outtok','policy','resendfp','runid','srcpath','srcseal']);
const COMPARE_MAX=1024;
// r44: every domain src/guard.mjs keys evidence under (guard_hmac answers only these)
const GUARD_DOMAINS=new Set(['dest','destid','actionfp','decisionfp','srcpath','srcseal','runid','outtok','newnum','secval','secorigin',
  'stmtsha','sigsha','scopefp','bodyint','autodedupe','policy','pinsfp','resendfp','hex','guardself','denybody','denytok','screensha']);   // r52: keyed digest of the exact approval-screen bytes   // r51 seesaw: keyed fps of human-denied bodies / their confidential-traced tokens (survive a restart)   // r50c2: keyed self-fp of the FULL guard id (identity match; alias is display only)
const SERVE_GUARD=values['serve-guard']===true;
const GUARD_BATCH_MAX=65536;
const MAX_LINE=8<<20;

let EVK;
try{EVK=loadEvidenceKey(keyPath);}catch(e){die(1,e.code??String(e.message??e));}
let WEBHOOK=null;
if(WEBHOOK_CFG){WEBHOOK=createWebhookService(WEBHOOK_CFG,{hmac:EVK.hmac,journalFile:pjoin(process.cwd(),'webhook-journal.jsonl')});
  const h=WEBHOOK.health();if(!h.ready)die(2,'BROKER_WEBHOOK: '+h.refusal);}

await claimSocketPath(sockPath);
const server=createServer({allowHalfOpen:true},(c)=>{   // r54: half-open so lines held for the peer uid are still answered after the peer's end()
  c.setEncoding('utf8');
  c.on('error',()=>{});   // r43: a peer reset (e.g. after COMPARE_BUDGET) must not end the Broker process
  // r56 (r52 + r54): the peer uid settles asynchronously (r54); peerAllowed / denyReason / isOwner are set in that callback and
  // nothing is answered before it. Every write goes through r52's per-connection promise chain, so answers (sync ops and the
  // async webhook ops alike) leave in request order, and the end after a peer half-close is queued behind them.
  let pUid=null,peerAllowed=false,isOwner=false,denyReason='PEER_UID_UNKNOWN',settled=false,closed=false,peerEnded=false;
  let buf='';let compares=0;let heldSince=null;let chain=Promise.resolve();
  const t0=performance.now();
  const w=(o)=>{if(!closed)try{c.write(JSON.stringify(o)+'\n');}catch{}};
  const endQ=(s)=>{chain=chain.then(()=>{if(!closed)try{s===undefined?c.end():c.end(s);}catch{}});};
  const pump=()=>{
    if(!settled||closed)return;
    let i;
    while((i=buf.indexOf('\n'))>=0){
      const line=buf.slice(0,i);buf=buf.slice(i+1);
      if(!line.trim())continue;
      const tq=heldSince??performance.now();   // queued since: the first held byte (held lines) or now
      let req,out;
      try{req=JSON.parse(line);}catch{out={ok:false,error:'BAD_JSON'};chain=chain.then(()=>w(out));continue;}
      const id=req&&req.id;
      if(req&&KEYED_OPS.has(req.op)&&!peerAllowed){out={id,ok:false,error:denyReason};chain=chain.then(()=>w(out));continue;}   // r49: keyed answers only for allowed peer uids
      if(req&&OWNER_OPS.has(req.op)&&!isOwner){out={id,ok:false,error:pUid===null?'PEER_UID_UNKNOWN':'OWNER_ONLY'};chain=chain.then(()=>w(out));continue;}   // r52
      if(req&&req.op==='compare'&&++compares>COMPARE_MAX){endQ(JSON.stringify({id,ok:false,error:'COMPARE_BUDGET'})+'\n');buf='';return;}
      // answers stay in request order (a webhook_send is async; the client sends one request at a time anyway)
      chain=chain.then(async()=>{const ts=performance.now();let o;try{o={id,ok:true,...(await handle(req))};}catch(err){o={id,ok:false,error:err.code??'BROKER_ERROR'};}w(o);
        const ms=performance.now()-ts,queued=ts-tq;
        if(ms>=SLOW_MS||queued>=SLOW_MS){const op=req&&METRIC_OPS.has(req.op)?req.op:'other';const d=req&&typeof req.domain==='string'&&(GUARD_DOMAINS.has(req.domain)||COMPARE_DOMAINS.has(req.domain))?req.domain:undefined;
          metric({broker_metric:'slow_request',op,...(d?{domain:d}:{}),n:op==='guard_hmac_many'&&Array.isArray(req.raws)?req.raws.length:1,ms:Math.round(ms),queued_ms:Math.round(queued)});}});
    }
    heldSince=null;
    if(peerEnded)endQ();
  };
  // r49: SO_PEERCRED uid of the connecting peer (null = undeterminable); r54: asynchronous, lines held until it settles
  const cancelPeer=peerUid(c,(u,result)=>{
    if(closed)return;
    pUid=u;peerAllowed=u!==null&&ALLOWED_UIDS.has(u);denyReason=u===null?'PEER_UID_UNKNOWN':'PEER_NOT_ALLOWED';
    isOwner=u!==null&&uid!==null&&u===uid;   // r52: owner ops only from this Broker's own uid
    settled=true;
    const ms=performance.now()-t0;
    if((result!=='ok'&&result!=='no-helper')||ms>=SLOW_MS)metric({broker_metric:'peer_uid',result,ms:Math.round(ms),held:(buf.match(/\n/g)||[]).length});
    pump();
  });
  c.on('data',(chunk)=>{
    if(closed)return;
    if(!settled&&heldSince===null)heldSince=performance.now();
    buf+=chunk;
    if(buf.length>MAX_LINE){buf='';endQ(JSON.stringify({ok:false,error:'BAD_JSON'})+'\n');return;}   // same bound; while held it caps all held lines
    pump();
  });
  // r54: the peer half-closed. Settled: end once the queued answers are written (r56: behind the chain). Held lines: answer them
  // once the uid settles (bounded by the 2000 ms kill timer), then end. Nothing held: nothing to answer -> drop it, kill its helper.
  c.on('end',()=>{peerEnded=true;if(settled)endQ();else if(buf.indexOf('\n')<0){closed=true;buf='';cancelPeer();c.destroy();}});
  c.on('close',()=>{closed=true;buf='';cancelPeer();});
});
function handle(req){
  const op=req&&req.op;
  // r50b kidstrict: key_id stays 8 hex (emitted); key_id32 is the 128-bit commitment (first 32 hex of sha256(K)) the Guard
  // keeps in memory to full-match replayed 32-hex rows. It is NOT the key (unkeyed sha256 prefix, which r42..r49 wrote to every
  // row) and the Guard never writes it to evidence.
  if(op==='health')return {key_id:EVK.id,key_id32:EVK.id32,pid:process.pid,uid:process.getuid?.()??null};
  if(op==='guard_hmac'){
    if(!SERVE_GUARD){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
    const domain=req.domain;
    if(typeof domain!=='string'||!GUARD_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    if(typeof req.raw!=='string'){const e=Error('BAD_REQUEST');e.code='BAD_REQUEST';throw e;}
    return {mac:EVK.hmac(req.raw,domain)};
  }
  if(op==='guard_hmac_many'){   // r44: a batch of the same answers (one round trip for a loop of Guard lookups)
    if(!SERVE_GUARD){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
    const domain=req.domain;
    if(typeof domain!=='string'||!GUARD_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    if(!Array.isArray(req.raws)||req.raws.length>GUARD_BATCH_MAX||!req.raws.every(x=>typeof x==='string')){const e=Error('BAD_REQUEST');e.code='BAD_REQUEST';throw e;}
    return {macs:req.raws.map(x=>EVK.hmac(x,domain))};
  }
  if(op==='hmac'||op==='mac'||op==='digest'){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
  if(op==='compare'){
    const domain=typeof req.domain==='string'?req.domain:'secval';
    if(!COMPARE_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    const raw=req.raw;const mac=req.mac;
    if(raw==null||typeof mac!=='string'||!/^[0-9a-f]{16,128}$/i.test(mac)){const e=Error('BAD_COMPARE');e.code='BAD_COMPARE';throw e;}
    const got=EVK.hmac(String(raw),domain);
    const a=Buffer.from(got,'hex'),b=Buffer.from(String(mac).toLowerCase(),'hex');
    const match=a.length===b.length&&timingSafeEqual(a,b);
    return {match:!!match};
  }
  if(op==='webhook_health'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return WEBHOOK.health();}
  if(op==='webhook_send'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}
    return WEBHOOK.send({dest_id:req.dest_id,content:req.content,attempt_id:req.attempt_id,files:req.files});}   // a Promise: awaited by the loop
  if(op==='webhook_resolve'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return WEBHOOK.resolve(req);}
  if(op==='webhook_unknown'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return {unknown:WEBHOOK.unknown()};}
  if(op==='owner_compare'){   // r52: the owner checks an exported approval-screen record against its keyed hash in evidence
    if(!OWNER_COMPARE_DOMAINS.has(req.domain)||typeof req.raw!=='string'||typeof req.mac!=='string'||!/^[0-9a-f]{16,128}$/i.test(req.mac)){const e=Error('BAD_COMPARE');e.code='BAD_COMPARE';throw e;}
    const a=Buffer.from(EVK.hmac(req.raw,req.domain),'hex'),b=Buffer.from(req.mac.toLowerCase(),'hex');
    return {match:a.length===b.length&&timingSafeEqual(a,b)};}
  if(op==='quit'){setImmediate(()=>server.close());return {bye:true};}
  const e=Error('UNKNOWN_OP');e.code='UNKNOWN_OP';throw e;
}
process.umask(0o177);
server.listen(sockPath,()=>{
  {let last=performance.now();const TICK=100;   // r54: event-loop stall monitor (unref'd: never keeps the Broker alive)
    setInterval(()=>{const n=performance.now();const lag=n-last-TICK;last=n;if(lag>=LAG_MS)metric({broker_metric:'loop_lag',ms:Math.round(lag)});},TICK).unref();}
  try{chmodSync(sockPath,SOCK_MODE);}catch(e){try{server.close();unlinkSync(sockPath);}catch{}die(2,'BROKER_SOCKET_CHMOD: '+(e.code??'FAILED'));}
  if(READY_FILE){   // r52: atomic (tmp in the same dir + rename), only now that the socket listens with its final mode
    const body=JSON.stringify({ready:true,pid:process.pid,socket:sockPath,key_id:EVK.id,socket_mode:SOCK_MODE.toString(8),webhook:WEBHOOK?WEBHOOK.health():null,at:new Date().toISOString()})+'\n';
    const tmp=READY_FILE+'.'+process.pid+'.tmp';
    try{writeFileSync(tmp,body,{mode:0o644,flag:'wx'});renameSync(tmp,READY_FILE);}catch(e){try{unlinkSync(tmp);}catch{}try{server.close();unlinkSync(sockPath);}catch{}die(2,'BROKER_READY_FILE: '+(e.code??'WRITE_FAILED'));}
  }
  process.stdout.write('BROKER_READY key_id='+EVK.id+' socket='+sockPath+' pid='+process.pid+'\n');
});
const shutdown=()=>{try{server.close();}catch{}try{unlinkSync(sockPath);}catch{}if(READY_FILE)try{unlinkSync(READY_FILE);}catch{}process.exit(0);};
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
if(values['exit-on-stdin-eof']){process.stdin.on('end',shutdown);process.stdin.on('close',shutdown);process.stdin.on('error',shutdown);process.stdin.resume();}
