// Conformance fixture for the toy operation toy.note (copied to test/actuator-fixtures/toy.note.mjs in the scratch tree).
// Counterparty = a 0700 directory with a "box" folder. stop() moves the folder away (verify: unreachable). The Broker variant puts the
// owner config in <Broker dir>/actuator-config/toy.note.json, exactly as an owner would (the suite also lists actuators:{"toy.note":{}}).
import {mkdtempSync,mkdirSync,chmodSync,writeFileSync,readdirSync,renameSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {brokerDir} from '../rig.mjs';
export const fact={name:'chars',limit:500};
export const target={kind:'toy_box',id:'toy:box'};
export const args=(text)=>({to:'box',text});
export const argsOtherTarget=(text)=>({to:'other',text});
function make(base,behaviours){const d=mkdtempSync(join(base,'toy-'));chmodSync(d,0o700);mkdirSync(join(d,'box'),{mode:0o700});
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(behaviours),{mode:0o600});const canary='toy-canary-'+randomBytes(12).toString('hex');
  return {cfg:{dir:d,test_fault_file:fault,secret:canary},canary,records:()=>{try{return readdirSync(join(d,'box')).length;}catch{return 0;}},
    stop:()=>{try{renameSync(join(d,'box'),join(d,'box.stopped'));}catch{}},
    tamper:async(ref)=>{try{writeFileSync(join(d,'box',String(ref)+'.txt'),'tampered at the counterparty');return true;}catch{return false;}}};}
export async function counterparty(base,behaviours=['ok']){const t=make(base,behaviours);return {ctxFor:()=>({config:t.cfg}),records:t.records,stop:t.stop,tamper:t.tamper,canary:t.canary};}
export async function brokerCounterparty(base,behaviours=['ok']){const d=brokerDir(base,{port:9});const t=make(base,behaviours);
  mkdirSync(join(d,'actuator-config'),{mode:0o700});writeFileSync(join(d,'actuator-config','toy.note.json'),JSON.stringify(t.cfg),{mode:0o600});
  return {dir:d,records:t.records,stop:t.stop,canary:t.canary};}
