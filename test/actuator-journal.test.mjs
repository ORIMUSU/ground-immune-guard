// S1: the common write-ahead journal (src/actuator-journal.mjs) and the webhook journal that now uses it.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import {openJournal,journalWrite} from '../src/actuator-journal.mjs';
import {openJournal as openWebhookJournal} from '../src/webhook-broker.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'aj-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const k=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',k).update(d+'\0'+raw).digest('hex');   // in-memory throwaway key
const SPEC={domain:'tjournal',badCode:'T_BAD',writeCode:'T_WRITE',init:()=>({rows:[]}),apply:(st,r)=>st.rows.push(r.type)};
test('lines chain, reload gives the same state, every line is applied once',()=>{
  const f=join(mkdtempSync(join(base,'a-')),'j.jsonl');const J=openJournal(f,hmac,SPEC);
  journalWrite(J,hmac,{type:'begin',attempt_id:'1'});journalWrite(J,hmac,{type:'end',attempt_id:'1'});
  const R=openJournal(f,hmac,SPEC);assert.equal(R.ok,true);assert.deepEqual(R.rows,['begin','end']);assert.equal(R.seq,2);assert.equal(R.prev,J.prev);
});
test('a changed, dropped or reordered line refuses the whole journal (fail closed)',()=>{
  const f=join(mkdtempSync(join(base,'b-')),'j.jsonl');const J=openJournal(f,hmac,SPEC);
  for(const t of ['a','b','c'])journalWrite(J,hmac,{type:t});
  const L=readFileSync(f,'utf8').split('\n').filter(Boolean);
  for(const bad of [[L[0],L[1].replace('"b"','"x"'),L[2]],[L[0],L[2]],[L[1],L[0],L[2]],[L[0],L[1],L[2],'{']]){
    writeFileSync(f,bad.join('\n')+'\n',{mode:0o600});const R=openJournal(f,hmac,SPEC);assert.equal(R.ok,false);assert.equal(R.code,'T_BAD');
    assert.throws(()=>journalWrite(R,hmac,{type:'z'}),/T_BAD/);}
});
test('group/other-readable journal is refused',()=>{
  const f=join(mkdtempSync(join(base,'c-')),'j.jsonl');const J=openJournal(f,hmac,SPEC);journalWrite(J,hmac,{type:'a'});chmodSync(f,0o644);
  assert.equal(openJournal(f,hmac,SPEC).ok,false);
});
test('webhook journal: begin without end reads back as UNKNOWN_DELIVERY and holds the same body',()=>{
  const f=join(mkdtempSync(join(base,'d-')),'webhook-journal.jsonl');const J=openWebhookJournal(f,hmac);
  journalWrite(J,hmac,{type:'begin',attempt_id:'a'.repeat(16),ref:'a'.repeat(12),body_k:'bk',mode:'enforce'});
  assert.equal(J.attempts.get('a'.repeat(16)).outcome,'PENDING');
  const R=openWebhookJournal(f,hmac);assert.equal(R.attempts.get('a'.repeat(16)).outcome,'UNKNOWN_DELIVERY');assert.equal(R.attempts.get('a'.repeat(16)).why,'BROKER_RESTART_MID_SEND');
  assert.equal(R.unknownByBody.get('bk'),'a'.repeat(16));
});
