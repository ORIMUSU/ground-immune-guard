#!/usr/bin/env node
// Test harness only (S4 uid split, existing users guard-broker-test 997 / guard-agent-test 994). Run as the BOX user, no sudo.
// Writes the box-side stage the sudo -u steps read from: Broker configs (no secrets: paths and uids only), the two C helpers
// built from this repo, and DUMMY token files owned by the box uid (a different uid from the Broker). Refuses unless the stage
// is a new directory directly under <repo>/.tmp-run. Prints file names and modes only (never content).
//   node make-stage.mjs <abs stage dir under .tmp-run> <abs Broker state dir S>
import {mkdirSync,writeFileSync,chmodSync,existsSync,statSync} from 'node:fs';
import {join,dirname,resolve,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'../..');
const [stage,S]=process.argv.slice(2);
if(!stage||!S||!isAbsolute(stage)||!isAbsolute(S)||dirname(stage)!==join(ROOT,'.tmp-run')||existsSync(stage)){process.stderr.write('make-stage: need a NEW <repo>/.tmp-run/<name> and an absolute state dir\n');process.exit(2);}
const BROKER=997,AGENT=994,OPERATOR=process.getuid();
mkdirSync(stage,{mode:0o755});chmodSync(stage,0o755);
for(const d of ['cfg','bin','out'])mkdirSync(join(stage,d),{mode:0o755});
mkdirSync(join(stage,'tok-box'),{mode:0o711});chmodSync(join(stage,'tok-box'),0o711);
// configs: one valid (guard-uid on, host = the operator/box uid, agents = 994) and the startup refusals of the S3 runbook
const base={evidence_key_path:join(S,'evidence-hmac.key'),allowed_uids:[AGENT,OPERATOR],agents:{'agent:a1':[AGENT]},delegations_path:join(S,'delegations.json'),actuators:{'git.push':{}}};
const V={'c-ok':{guard_host_uids:[OPERATOR],guard_uid_enabled:true},'c-off':{},'c-is-broker':{guard_host_uids:[BROKER],guard_uid_enabled:true},
  'c-overlap':{guard_host_uids:[AGENT],guard_uid_enabled:true},'c-legacy':{guard_uids:[OPERATOR],guard_uid_enabled:true},
  'c-conflict':{guard_uids:[OPERATOR],guard_host_uids:[OPERATOR],guard_uid_enabled:true},'c-empty':{guard_host_uids:[],guard_uid_enabled:true}};
for(const [n,o] of Object.entries(V)){const f=join(stage,'cfg',n+'.json');writeFileSync(f,JSON.stringify({...base,...o}));chmodSync(f,0o644);}
writeFileSync(join(stage,'cfg','delegations.json'),'[]');chmodSync(join(stage,'cfg','delegations.json'),0o644);
for(const [out,args,src] of [['libset-nondumpable.so',['-shared','-fPIC'],'set-nondumpable.c'],['broker-peercred',['-O2'],'broker-peercred.c']]){
  const r=spawnSync('cc',[...args,'-o',join(stage,'bin',out),join(ROOT,'src',src)],{encoding:'utf8'});if(r.status!==0){process.stderr.write('cc failed\n');process.exit(1);}chmodSync(join(stage,'bin',out),0o755);}
// dummy tokens owned by the box uid (NOT the Broker uid); content is random, never a real credential
for(const [n,m] of [['box-0600',0o600],['box-0644',0o644],['box-0400',0o400]]){const f=join(stage,'tok-box',n);writeFileSync(f,'dummy-uidsplit-'+randomBytes(12).toString('hex')+'\n',{mode:0o600});chmodSync(f,m);}
const list=(d)=>spawnSync('/usr/bin/find',[d,'-printf','%M %u %p\n'],{encoding:'utf8'}).stdout;
process.stdout.write(list(stage));
