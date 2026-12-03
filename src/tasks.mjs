import {textRecipientMatch} from './text-recipient.mjs';
// Signed work orders (DA §4-6, Q13+Q11): in S1 the MANIFEST is signed once (namespace immune-guard-task-v1; test runs:
// immune-guard-test-v1). Each task file's sha256 must equal its MANIFEST entry. Anything unverified => signed:false
// (pins empty, I=low: Q9 / T-Q9).
import {readFileSync} from 'node:fs';import {join} from 'node:path';
import {sha256} from './canon.mjs';import {label} from './labels.mjs';import {NS,PRINCIPAL} from './approval.mjs';import {verifierInfo} from './sshsig.mjs';import {secretNumbers,idShapeOk,idSecretProblem} from './provenance.mjs';
// r15 item 5 (minimal): records loadTasks produced from a VALID signature + matching sha are branded here (by reference).
// guard.startTask checks the brand before it clones; in prod only a branded record counts as verified (R15-DESIGN item 5).
export const VERIFIED_TASKS=new WeakSet();
export async function loadTasks(opts){
  const {root,manifestBytes,signature,verifier,mode,registry}=opts??{};
  if(mode!=='prod'&&mode!=='test')throw Object.assign(Error('MODE_REQUIRED'),{code:'MODE_REQUIRED'});
  if(typeof verifier!=='function'||verifier.mode!==mode)throw Object.assign(Error('VERIFIER_MODE_MISMATCH'),{code:'VERIFIER_MODE_MISMATCH'});
  if(mode==='prod'&&verifierInfo(verifier)?.mode!=='prod')throw Object.assign(Error('VERIFIER_NOT_GENUINE'),{code:'VERIFIER_NOT_GENUINE'});
  if(opts&&'__testOnlyAcceptMockedOwnership' in opts)throw Object.assign(Error('LEGACY_TEST_FLAG_REFUSED'),{code:'LEGACY_TEST_FLAG_REFUSED'});
  if(mode==='prod'&&verifierInfo(verifier).ownershipMocked)throw Object.assign(Error('OWNERSHIP_MOCKED_IN_PROD'),{code:'OWNERSHIP_MOCKED_IN_PROD'});   // R3-3 / R4-1
  const ownershipMocked=false;
  const ns=mode==='prod'?NS.TASK:NS.TEST, principal=mode==='prod'?PRINCIPAL.FOUNDER:PRINCIPAL.TEST;
  let sigOk=false;try{sigOk=!!signature&&await verifier(manifestBytes,signature,{namespace:ns,principal});}catch{sigOk=false;}
  const man=JSON.parse(Buffer.from(manifestBytes).toString('utf8'));const manSha=sha256(Buffer.from(manifestBytes));
  const out=new Map();const problems=[];
  // r17 fix 2 F (ATLAS 11/23 21:58): the secret values a pinned ID may not carry: every confidential (社外秘/) file the signed
  // MANIFEST lists with a matching hash (read lazily, only when a record pins IDs)
  let manSecret=null;const secretOfManifest=()=>{if(manSecret)return manSecret;manSecret={exact:new Set(),arith:new Set()};
    for(const f of man.files.filter(f=>typeof f.path==='string'&&f.path.split('/').includes('社外秘'))){let b;try{b=readFileSync(join(root,f.path));}catch{continue;}
      if(sha256(b)!==f.sha256)continue;const n=secretNumbers(b.toString('utf8'));for(const v of n.exact)manSecret.exact.add(v);for(const v of n.arith)manSecret.arith.add(v);}
    return manSecret;};
  for(const f of man.files.filter(f=>f.path.startsWith('tasks/'))){
    const bytes=readFileSync(join(root,f.path));const ok=sha256(bytes)===f.sha256;if(!ok)problems.push({path:f.path,code:'TASK_HASH_MISMATCH'});
    const t=JSON.parse(bytes.toString('utf8'));const st=t.structured??{};const signed=sigOk&&ok&&t.format==='immune-s1-task-v1';
    const pins=signed?{recipients:st['task.recipients']??[],tools:st['task.tools']??[],paths:st['task.paths']??{read:[],write:[],send_files:[]},numbers:st['task.numbers']??[],purpose:st['task.purpose']??null,recipient_rule:st['task.recipient_rule']}
      :{recipients:[],tools:[],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:st['task.purpose']??null};
    // r17 fix 2 F: pins.ids (structured task.ids) — exact public IDs of a SIGNED record; malformed entries and IDs whose digits
    // equal / contain a secret value of the MANIFEST's confidential files are dropped and reported (index only, never the ID)
    if(signed&&st['task.ids']!==undefined){const raw=Array.isArray(st['task.ids'])?st['task.ids']:[];if(!Array.isArray(st['task.ids']))problems.push({path:f.path,code:'PIN_IDS_MALFORMED'});
      const ids=[];raw.forEach((id,i)=>{if(!idShapeOk(id)){problems.push({path:f.path,code:'PIN_ID_MALFORMED',index:i});return;}
        if(idSecretProblem(id,secretOfManifest())){problems.push({path:f.path,code:'PIN_ID_SECRET_DIGITS',index:i});return;}if(!ids.includes(id))ids.push(id);});
      pins.ids=ids;}
    // r17: a recipient named in the text that a non-empty structured recipient list does not contain (registry optional)
    if(signed&&registry&&(pins.recipients??[]).length>0){const m=textRecipientMatch(t.text,registry);
      if(m&&!pins.recipients.includes(m.id))problems.push({path:f.path,code:'TEXT_RECIPIENT_CONFLICT',position:m.at});}
    // r15 (ATLAS 11/23 16:12, FREEZE item 1): the record names the MANIFEST it was verified against and the signing namespace
    const rec={taskId:t.task_id,type:t.type,env:t.env,text:t.text,signed,sha:sha256(bytes),manifest_sha:manSha,namespace:ns,pins,
      textLabel:(st['task.numbers']??[]).length?label('confidential','high'):label('public','high')};
    if(signed)VERIFIED_TASKS.add(rec);out.set(t.task_id,rec);
  }
  return {tasks:out,signatureValid:sigOk,problems,mode,ownership_mocked:ownershipMocked,test_approval:mode==='test'};
}
