// IMMUNE Guard MCP shell: admin command `mcp-shell-admin owner-clear <config-path> <statement-file> <signature-file>`.
// Trusted side; NOT an MCP tool. Manual only: the owner's approval and signature are required (the statement is the 7-line IMMUNE-CLEAR-v1
// text, signed by the owner key in NS.CLEAR). It reads the two files strictly (absolute path, no symlink, a regular file, size cap), then runs clearCore
// (owner-clear.mjs): it takes the single-instance lock (refused while the shell runs), checks both stores, verifies with the real ssh-keygen, records the
// nonce (fsync) BEFORE the clear, appends the clear, and closes. Success: 'OWNER_CLEARED\n' on stdout, rc 0 (no key, statement, nonce or path).
// Failure: ONE code line on stderr, nothing on stdout, rc 2. The shell reads the result at its next start.
// deps: {load(configPath), readInput(path, maxBytes) -> Buffer|null, clear(config, {statement, signature}) -> clearCore result}.
import {openSync,readSync,closeSync,fstatSync,lstatSync,constants as C} from 'node:fs';
import {isAbsolute,normalize} from 'node:path';
import {MAX_STATEMENT_BYTES} from './clear-statement.mjs';
export const CLEAR_ADMIN_CODES=Object.freeze({USAGE:'ADMIN_USAGE',INPUT:'ADMIN_CLEAR_INPUT_BAD',INTERNAL:'ADMIN_INTERNAL'});
export const MAX_SIGNATURE_BYTES=4096;
const A=CLEAR_ADMIN_CODES;
const ONE_LINE=/^[A-Z0-9_]+\n$/;
/** reads a small input file strictly; null on any problem. Never throws. */
export function readInputFile(path,maxBytes){
  let fd=null;
  try{
    if(typeof path!=='string'||!isAbsolute(path)||normalize(path)!==path)return null;
    const l=lstatSync(path);if(l.isSymbolicLink()||!l.isFile())return null;
    fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW);const f=fstatSync(fd);
    if(f.ino!==l.ino||f.dev!==l.dev||!f.isFile())return null;
    if(f.size<1||f.size>maxBytes)return null;
    const buf=Buffer.alloc(f.size);let n=0;while(n<f.size){const r=readSync(fd,buf,n,f.size-n,n);if(r<=0)break;n+=r;}
    return n===f.size?buf:null;
  }catch{return null;}
  finally{if(fd!==null)try{closeSync(fd);}catch{}}
}
export async function runOwnerClear(argv,deps){
  const fail=(code)=>({rc:2,stdout:'',stderr:code+'\n'});
  try{
    if(!Array.isArray(argv)||argv.length!==4||argv[0]!=='owner-clear'||argv.slice(1).some((x)=>typeof x!=='string'||x.length===0))return fail(A.USAGE);
    const c=deps.load(argv[1]);
    if(!c||c.ok!==true)return {rc:2,stdout:'',stderr:typeof c?.stderr==='string'&&ONE_LINE.test(c.stderr)?c.stderr:A.INTERNAL+'\n'};
    const statement=deps.readInput(argv[2],MAX_STATEMENT_BYTES),sig=deps.readInput(argv[3],MAX_SIGNATURE_BYTES);
    if(!Buffer.isBuffer(statement)||!Buffer.isBuffer(sig))return fail(A.INPUT);
    const r=await deps.clear(c.config,{statement,signature:sig.toString('utf8')});
    if(!r||r.ok!==true)return {rc:2,stdout:'',stderr:typeof r?.stderr==='string'&&ONE_LINE.test(r.stderr)?r.stderr:A.INTERNAL+'\n'};
    return {rc:0,stdout:'OWNER_CLEARED\n',stderr:''};
  }catch{return fail(A.INTERNAL);}
}
