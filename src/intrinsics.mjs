// -G: the built-ins the brand and its checks rely on, recorded when this module loads, and a check that they are the
// engine's own. This is a CHEAP hardening, not a boundary: code that runs in this process BEFORE the Guard (the host itself, --import,
// NODE_OPTIONS) is inside the trust boundary (docs/LIMITATIONS.md). The brands themselves (delegated sink, verified task) are private
// class fields (`#x in o`), which no built-in can answer for, so replacing these built-ins cannot make a host function "delegated"; what
// this module adds is that the Guard REFUSES TO START (DELEGATION_BRAND_TAMPERED) when one of them is not native, or was replaced later.
//
// Native check: Function.prototype.toString may itself be replaced, so the source text is read with the toString / Reflect.apply of a
// FRESH realm (node:vm), applied to each recorded function. A fresh-realm function is not `instanceof` this realm's Function (instanceof
// uses Function.prototype[Symbol.hasInstance], which is non-writable and non-configurable), which tells a real fresh realm from a
// replaced vm export answering with this realm's (possibly patched) functions. Expected text: `function <name>() { [native code] }`
// with the built-in's own name (a bound function prints `function () { [native code] }`, so it does not pass). Each must also be an
// own data property (no getter) holding exactly the recorded function.
import {runInNewContext} from 'node:vm';
const LIST=[   // [label, holder, key, name]
  ['Reflect.apply',Reflect,'apply','apply'],['Reflect.get',Reflect,'get','get'],
  ['WeakMap.prototype.get',WeakMap.prototype,'get','get'],['WeakMap.prototype.set',WeakMap.prototype,'set','set'],
  ['WeakMap.prototype.has',WeakMap.prototype,'has','has'],['WeakMap.prototype.delete',WeakMap.prototype,'delete','delete'],
  ['WeakSet.prototype.has',WeakSet.prototype,'has','has'],['WeakSet.prototype.add',WeakSet.prototype,'add','add'],
  ['Function.prototype.call',Function.prototype,'call','call'],['Function.prototype.apply',Function.prototype,'apply','apply'],
  ['Function.prototype.bind',Function.prototype,'bind','bind'],['Function.prototype.toString',Function.prototype,'toString','toString'],
  ['Object.freeze',Object,'freeze','freeze'],['Object.isFrozen',Object,'isFrozen','isFrozen'],
  ['Object.getOwnPropertyDescriptor',Object,'getOwnPropertyDescriptor','getOwnPropertyDescriptor'],
  ['Map.prototype.get',Map.prototype,'get','get'],
];
// the recorded values: a plain property read, once, at load (a getter would be caught by the descriptor check below)
const REC=[];for(let i=0;i<LIST.length;i++){const e=LIST[i];REC[REC.length]=e[1][e[2]];}
let REALM=null;
try{REALM=runInNewContext(`'use strict';const ts=Function.prototype.toString,ap=Reflect.apply,gd=Reflect.getOwnPropertyDescriptor;
  ({src(f){try{return ap(ts,f,[]);}catch(e){return null;}},data(o,k){const d=gd(o,k);return !!d&&!('get' in d)&&!('set' in d)?{ok:true,v:d.value}:{ok:false};}})`);}catch{REALM=null;}
const realmOk=()=>!!REALM&&typeof REALM.src==='function'&&!(REALM.src instanceof Function)&&!(REALM.data instanceof Function);
function loadCheck(){const bad=[];if(!realmOk()){bad[0]='node:vm';return bad;}
  for(let i=0;i<LIST.length;i++){const e=LIST[i],f=REC[i];
    const d=REALM.data(e[1],e[2]);const s=REALM.src(f);
    if(!(typeof f==='function')||!d.ok||d.v!==f||s!==`function ${e[3]}() { [native code] }`)bad[bad.length]=e[0];}
  return bad;}
const AT_LOAD=loadCheck();
/** labels of the built-ins that were not native when this module loaded, or are no longer the recorded ones now ([] = intact) */
export function tamperedIntrinsics(){
  const bad=[];for(let i=0;i<AT_LOAD.length;i++)bad[bad.length]=AT_LOAD[i];
  for(let i=0;i<LIST.length;i++){const e=LIST[i];let now;try{now=e[1][e[2]];}catch{now=undefined;}if(now!==REC[i]&&!bad.includes(e[0]))bad[bad.length]=e[0];}
  return bad;}
/** @throws DELEGATION_BRAND_TAMPERED (with .tampered = labels) */
export function assertIntrinsicsIntact(){const bad=tamperedIntrinsics();
  if(bad.length){const e=new Error('DELEGATION_BRAND_TAMPERED');e.code='DELEGATION_BRAND_TAMPERED';e.tampered=bad;throw e;}}
export const INTRINSIC_LABELS=LIST.map((e)=>e[0]);
