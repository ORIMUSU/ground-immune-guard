// the per-operation owner config, loaded ONCE in the common layer for every registered kind alike, so a new
// operation needs no config code of its own: the Broker config's actuators[<kind>] when it is a non-empty object, else
// <Broker cwd>/actuator-config/<kind>.json (before, only the built-in modules read that file themselves; a new module that used
// ctx.config got the empty {} from actuators[<kind>]). The file must be a regular file (lstat: no symlink) owned by the Broker uid,
// without group/other write, at most 64 KiB, one JSON object. Anything else gives null and the operation refuses (fail closed).
// Read on every call, as the modules did; nothing is cached.
import {lstatSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
const KIND_RE=/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*)+$/;
export function actuatorConfig(kind,inline,dir=process.cwd()){
  if(inline&&typeof inline==='object'&&!Array.isArray(inline)&&Object.keys(inline).length)return inline;
  if(typeof kind!=='string'||!KIND_RE.test(kind))return null;
  const f=join(dir,'actuator-config',kind+'.json');let st;try{st=lstatSync(f);}catch{return inline??null;}   // no file: as before
  if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o022)||st.size>65536)return null;
  try{const c=JSON.parse(readFileSync(f,'utf8'));return c&&typeof c==='object'&&!Array.isArray(c)?c:null;}catch{return null;}
}
