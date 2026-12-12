// Conformance fixture for file.delete (test side only): same Broker-owned directory. args(text) makes sure out/<h>.txt holds
// `text` (the deleted content is the body the owner sees). A delete keeps the file in .trash/<attempt>: records = .trash entries.
import {existsSync,writeFileSync,readdirSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {makeRoot} from './file.write.mjs';
import {brokerDir} from '../rig.mjs';
const OP='file.delete';const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,16);
let ROOT=null;const done=new Set();
const seed=(top,text)=>{if(!ROOT)return;try{mkdirSync(join(ROOT,top),{mode:0o700});}catch{}const f=join(ROOT,top,h(text)+'.txt');if(!existsSync(f))writeFileSync(f,text,{mode:0o600});};
export const fact={name:'bytes',limit:500};
export const target={kind:'broker_dir',id:'broker-dir:out'};
export const args=(text)=>{seed('out',text);return {path:'out/'+h(text)+'.txt'};};
export const argsOtherTarget=(text)=>{seed('other',text);return {path:'other/'+h(text)+'.txt'};};
const count=(root)=>{try{return readdirSync(join(root,'.trash')).length;}catch{return 0;}};
export async function counterparty(base,behaviours=['ok']){const r=makeRoot(base,behaviours);ROOT=r.root;
  return {ctxFor:()=>({config:r.cfg}),records:()=>count(r.root),stop:r.stop,tamper:r.tamper,canary:'no-secret-in-file-actuator'};}
export async function brokerCounterparty(base,behaviours=['ok']){const d=brokerDir(base,{port:9});const r=makeRoot(base,behaviours);ROOT=r.root;
  mkdirSync(join(d,'actuator-config'),{mode:0o700});writeFileSync(join(d,'actuator-config',OP+'.json'),JSON.stringify(r.cfg),{mode:0o600});
  return {dir:d,records:()=>count(r.root),stop:r.stop,canary:r.root};}
