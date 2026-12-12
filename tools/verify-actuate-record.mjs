#!/usr/bin/env node
// receiving-side check of one Broker actuate record (src/actuate-record-verify.mjs) as a separate process.
// Input: ONE JSON object on stdin (no paths or keys in argv, like the Broker):
//   {journal_path, anchor_path, key_path, statement_path, sig_path, delegation_path,
//    approval:{mode:'test'|'prod', allowed_signers, krl, test_signers?, founder_pin?, deployment_profile?, sig_dir},   (founder_pin XOR deployment_profile)
//    expect:{attempt_id, op_kind, target_kind, target_id, content, bind, body_digest, record_ref, delegation_sha}}
// The key goes through loadEvidenceKey (absolute path, 0400/0600, owner, every ancestor: EVIDENCE_KEY_* fail closed); the signature
// through createSshVerifier (the Broker's verifier; prod mode keeps its root-owned file rules). sig_dir is REQUIRED (the verifier's
// scratch dir; no OS temp dir default here). Files are opened O_NOFOLLOW, regular, at most 64 MiB (journal) / 256 KiB (others).
// Output: one JSON line {ok:true,attempt_id,record_ref,begin_seq,end_seq,lines} or {ok:false,code}. Exit 0 ok, 1 refused, 2 input/config.
import {openSync,fstatSync,readSync,closeSync,constants as FS} from 'node:fs';
import {isAbsolute} from 'node:path';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {buildApprovalVerifier} from '../src/approval-config.mjs';
import {verifyActuateRecord} from '../src/actuate-record-verify.mjs';
const out=(o,code)=>{process.stdout.write(JSON.stringify(o)+'\n');process.exit(code);};
const bad=(code)=>out({ok:false,code},2);
function readSmall(p,max,code){
  if(typeof p!=='string'||!isAbsolute(p))bad(code);
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{bad(code);}
  try{const st=fstatSync(fd);if(!st.isFile()||st.size>max)bad(code);const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}
    if(n!==st.size)bad(code);return b.toString('utf8');}finally{try{closeSync(fd);}catch{}}}
let raw='';process.stdin.setEncoding('utf8');
for await(const c of process.stdin){raw+=c;if(raw.length>1<<20)bad('INPUT_TOO_LARGE');}
let req;try{req=JSON.parse(raw);}catch{bad('INPUT_BAD');}
if(!req||typeof req!=='object')bad('INPUT_BAD');
const ap=req.approval;if(!ap||typeof ap!=='object'||typeof ap.sig_dir!=='string'||!isAbsolute(ap.sig_dir))bad('APPROVAL_CONFIG_BAD');
let key;try{key=loadEvidenceKey(req.key_path);}catch(e){bad(typeof e?.code==='string'?e.code:'EVIDENCE_KEY_BAD');}
let verifier;try{verifier=buildApprovalVerifier(ap,ap.sig_dir);}   // the Broker's own builder; approval.deployment_profile is read exactly as the Broker reads it
catch(e){bad(typeof e?.code==='string'?e.code:'APPROVAL_CONFIG_BAD');}
const journal=readSmall(req.journal_path,64<<20,'JOURNAL_UNREADABLE');
const anchor=readSmall(req.anchor_path,4096,'ANCHOR_UNREADABLE');
const statement=readSmall(req.statement_path,256<<10,'STATEMENT_UNREADABLE');
const sig=readSmall(req.sig_path,8<<10,'SIG_UNREADABLE');
let delegation;try{delegation=JSON.parse(readSmall(req.delegation_path,256<<10,'DELEGATION_UNREADABLE'));}catch{bad('DELEGATION_BAD');}
const r=await verifyActuateRecord({journal,anchor,hmac:key.hmac,proof:{statement,sig},verifier,mode:ap.mode,delegation,expect:req.expect});
out(r,r.ok?0:1);
