// Conformance fixture for git.push (test side only). Counterparty = a local bare repository (receive.denyNonFastForwards) with
// one initial commit on refs/heads/trial. Behaviours via the actuator's test_only fault seam: 'error_created' (pushed, answer lost),
// 'hang_created' (pushed, no answer). records = commits on the ref after the initial one. tamper(ref) = the ref is reset to the
// initial commit (the pushed commit is no longer on it). stop() = the repository goes away.
import {mkdtempSync,chmodSync,writeFileSync,mkdirSync,renameSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {brokerWith} from './github.release.mjs';
const REF='refs/heads/trial';const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
const ENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:ENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]+': '+r.stderr);return r.stdout.trim();};
export const fact={name:'chars',limit:500};
export const target={kind:'git_ref',id:'git:'+REF};
export const args=(text)=>({ref:REF,path:'notes/'+h(text)+'.txt',content:text});
export const argsOtherTarget=(text)=>({ref:'refs/heads/other',path:'notes/'+h(text)+'.txt',content:text});
function repo(base,behaviours){const d=mkdtempSync(join(base,'fx-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:ENV});g(bare,['config','receive.denyNonFastForwards','true']);
  const blob=g(bare,['hash-object','-w','--stdin'],'trial\n');const tree=g(bare,['mktree'],`100644 blob ${blob}\tREADME\n`);
  const first=g(bare,['commit-tree',tree,'-m','initial']);g(bare,['update-ref',REF,first]);
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(behaviours),{mode:0o600});
  const cfg={bare,work:join(d,'broker-work.git'),refs:[REF],test_only:true,test_fault_file:fault};
  const records=()=>{try{return Number(g(bare,['rev-list','--count',REF]))-1;}catch{return 0;}};
  return {cfg,records,stop:()=>{try{renameSync(bare,bare+'.stopped');}catch{}},tamper:async()=>{try{g(bare,['update-ref',REF,first]);return true;}catch{return false;}}};}
export async function counterparty(base,behaviours=['ok']){const r=repo(base,behaviours);return {ctxFor:()=>({config:r.cfg}),records:r.records,canary:'no-secret-in-local-git',stop:r.stop,tamper:r.tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const r=repo(base,behaviours);return {dir:brokerWith(base,'git.push',r.cfg),records:r.records,canary:r.cfg.bare,stop:r.stop};}
