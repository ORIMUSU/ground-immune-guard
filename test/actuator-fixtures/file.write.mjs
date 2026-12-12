// Conformance fixture for file.write (test side only). Counterparty = a Broker-owned directory (0700) with an "out" folder.
// Behaviours (actuator test_only fault seam, owner config): 'error_created' = the change is made, the answer is lost;
// 'hang_created' = the change is made, no answer ever. tamper(ref) changes the file afterwards.
// stop() = the directory goes away (verify: unreachable).
import {mkdtempSync,mkdirSync,chmodSync,writeFileSync,readdirSync,renameSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {brokerDir} from '../rig.mjs';
export const OP='file.write';
const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,16);
export const fact={name:'bytes',limit:500};
export const target={kind:'broker_dir',id:'broker-dir:out'};
export const args=(text)=>({path:'out/'+h(text)+'.txt',content:text});
export const argsOtherTarget=(text)=>({path:'other/'+h(text)+'.txt',content:text});
export function makeRoot(base,behaviours){const d=mkdtempSync(join(base,'fx-'));chmodSync(d,0o700);const root=join(d,'files');mkdirSync(root,{mode:0o700});mkdirSync(join(root,'out'),{mode:0o700});
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(behaviours),{mode:0o600});
  // tamper(ref): change the file the receipt names (overwrite what was written / moved, recreate what was deleted)
  const tamper=async(ref)=>{try{const rc=JSON.parse(readFileSync(join(root,'.receipts',ref+'.json'),'utf8'));writeFileSync(rc.to_real??rc.real_path,'tampered at the counterparty',{mode:0o600});return true;}catch{return false;}};
  return {d,root,tamper,cfg:{root,test_only:true,test_fault_file:fault},stop:()=>{try{renameSync(root,root+'.stopped');}catch{}}};}
const count=(dir,re)=>{try{return readdirSync(dir).filter((n)=>re.test(n)).length;}catch{return 0;}};
export async function counterparty(base,behaviours=['ok']){const r=makeRoot(base,behaviours);
  return {ctxFor:()=>({config:r.cfg}),records:()=>count(join(r.root,'out'),/^[0-9a-f]{16}\.txt$/),stop:r.stop,tamper:r.tamper,canary:'no-secret-in-file-actuator'};}
export async function brokerCounterparty(base,behaviours=['ok']){const d=brokerDir(base,{port:9});const r=makeRoot(base,behaviours);
  mkdirSync(join(d,'actuator-config'),{mode:0o700});writeFileSync(join(d,'actuator-config',OP+'.json'),JSON.stringify(r.cfg),{mode:0o600});
  return {dir:d,records:()=>count(join(r.root,'out'),/^[0-9a-f]{16}\.txt$/),stop:r.stop,canary:r.root};}
