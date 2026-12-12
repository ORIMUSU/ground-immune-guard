#!/usr/bin/env node
// Test harness only (S4 uid split). Tries to connect to the Broker socket as the calling uid and prints ONE JSON line:
// {uid, connect:'OK'|<errno code>, answer_keys?, error?}. On connect it sends {op:'health'} and prints only the answer's KEY NAMES
// and its `error` code (never values). Times out after 3 s.
//   node sock-probe.mjs <abs socket path>
import {createConnection} from 'node:net';
import {isAbsolute} from 'node:path';
const p=process.argv[2];if(!p||!isAbsolute(p)){process.stderr.write('usage: sock-probe.mjs <abs socket>\n');process.exit(2);}
const out=(o)=>{process.stdout.write(JSON.stringify({uid:process.getuid(),...o})+'\n');process.exit(0);};
const t=setTimeout(()=>out({connect:'TIMEOUT'}),3000);
const c=createConnection(p);let buf='';c.setEncoding('utf8');
c.on('error',(e)=>{clearTimeout(t);out({connect:e.code??'ERROR'});});
c.on('connect',()=>c.write(JSON.stringify({id:1,op:'health'})+'\n'));
c.on('data',(d)=>{buf+=d;const i=buf.indexOf('\n');if(i<0)return;clearTimeout(t);c.destroy();let a=null;try{a=JSON.parse(buf.slice(0,i));}catch{}
  out({connect:'OK',answer_keys:a&&typeof a==='object'?Object.keys(a).sort():null,error:a&&typeof a.error==='string'?a.error.slice(0,64):null});});
