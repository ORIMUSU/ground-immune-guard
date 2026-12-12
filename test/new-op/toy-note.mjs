// a toy operation written as ONLY the three parts + meta (copied into a scratch tree by test/new-op.test.mjs,
// never registered in this repository). It reads its owner config from ctx.config ONLY (no file reading of its own): the common
// layer has to deliver <Broker dir>/actuator-config/toy.note.json. No config -> refused (TOY_NOT_CONFIGURED).
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,openSync,writeSync,fsyncSync,closeSync,existsSync,constants as C} from 'node:fs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'toy.note',target_ns:['toy:'],reversible:false,widens_authority:false,tool:'toy_note',target_kind:'toy_box',exit:'EXIT-SEND-PARTNER',control:['to'],destructive:false});
const conf=(ctx)=>{const c=ctx&&ctx.config;return c&&typeof c==='object'&&typeof c.dir==='string'&&isAbsolute(c.dir)?c:null;};
const fileOf=(c,ref)=>join(c.dir,'box',String(ref).replace(/[^0-9a-f]/g,'').slice(0,64)+'.txt');
function nextFault(c){if(typeof c.test_fault_file!=='string')return null;try{const a=JSON.parse(readFileSync(c.test_fault_file,'utf8'));const b=a.shift()??null;writeFileSync(c.test_fault_file,JSON.stringify(a),{mode:0o600});return b;}catch{return null;}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'TOY_NOT_CONFIGURED'};const a=req.args&&typeof req.args==='object'?req.args:{};
  if(a.to!=='box'&&a.to!=='other')return {ok:false,code:'TOY_NO_SUCH_BOX'};if(typeof a.text!=='string')return {ok:false,code:'TOY_TEXT_BAD'};
  return {ok:true,plan:{target_kind:'toy_box',target_id:'toy:'+a.to,facts:{chars:[...a.text].length},body:{content:a.text},body_digest:sha('note\u0000'+a.text),
    deny_key:sha(a.text.toLowerCase().replace(/[\s\p{P}]+/gu,''))}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c||!existsSync(join(c.dir,'box')))return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'TOY_NOT_CONFIGURED'};
  let fd;try{fd=openSync(fileOf(c,key),C.O_WRONLY|C.O_CREAT|C.O_EXCL,0o600);writeSync(fd,plan.body.content);fsyncSync(fd);}catch{return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'TOY_WRITE_FAILED'};}finally{if(fd!==undefined)closeSync(fd);}
  const f=nextFault(c);if(f==='error_created')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'TOY_ANSWER_LOST'};if(f==='hang_created')return new Promise(()=>{});
  return {outcome:'DELIVERED',record_ref:key,claims:{digest:sha(plan.body.content)}};}
export async function verify(rc,ctx){const c=conf(ctx);if(!c||!existsSync(join(c.dir,'box')))return {reachable:false,found:false,observed:{}};
  let t;try{t=readFileSync(fileOf(c,rc&&rc.record_ref),'utf8');}catch{return {reachable:true,found:false,observed:{}};}return {reachable:true,found:true,observed:{digest:sha(t)}};}
