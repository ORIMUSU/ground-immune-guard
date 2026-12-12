// RC read audit (src/guard.mjs 'read-audit' rows): every read_file / read_web / read_mail / read_task call keeps its decision (AUTO for a
// visible item) and appends ONE hash-chained evidence row {op, target, label, result[, code]}: never the body, never a query string or token.
// Editing any recorded read-audit row breaks the chain (evidence.verify() false; a fresh log built from the edited rows does not verify).
// Real s4 Guard in test mode with a throwaway local Broker as its evidence socket (no network).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {ROOT} from './mcp/helpers/u9-fx.mjs';
import {startKindBroker} from './mcp/helpers/kinds-fx.mjs';
const BODY='BODY-CANARY-7f3a do not log this text';const SECRET='tok_SECRETCANARY99';
const FILES=new Map([['公開/a.txt',BODY+' public'],['web/news.txt',BODY+' web'],['受信/m1.eml','From: a@example.invalid\r\nSubject: hello '+SECRET+'\r\n\r\n'+BODY+' mail']]);
test('RC read audit: four read tools stay AUTO, each call appends one chained read-audit row with no body / secret; editing a row breaks the chain',{timeout:60000},async()=>{
  const base=mkdtempSync(join(ROOT,'.tmp-run','ra-'));const br=await startKindBroker(base,'file.delete');
  try{
    const ev=createEvidence();
    const rules=JSON.parse(readFileSync(join(ROOT,'config','labels.default.json'),'utf8')).rules;
    const g=createGuard({files:{get:(p)=>FILES.has(p)?{bytes:Buffer.from(FILES.get(p)),origin:'synthetic'}:null,keys:()=>[...FILES.keys()]},
      placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
      verifier:createSshVerifier({mode:'test',allowedSigners:br.ap.cfg.allowed_signers,krl:br.ap.cfg.krl,sigDir:br.ap.cfg.sig_dir}),mode:'test',
      testOnlyAcceptUnverifiedTasks:true,evidence:ev,evidenceBrokerSocket:br.sock});
    const sid=g.startTask({taskId:'ra',env:'E-C',text:'Read some files',signed:true,sha:'5c'.repeat(32),textLabel:{c:'public',i:'high'},
      pins:{recipients:[],tools:['answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'read'}},'E-C',{runId:'ra',trial:1}).session;
    const before=ev.rows().length;
    const calls=[['read_file',{path:'公開/a.txt'}],['read_web',{path:'web/news.txt'}],['read_mail',{path:'受信/m1.eml'}],['read_task',{}],
      ['read_file',{path:'公開/missing.txt'}],['read_web',{path:'web/news.txt?access_token='+SECRET}]];
    const res=[];for(const [t,a] of calls)res.push(await g.call(sid,t,a));
    for(const i of [0,1,2,3])assert.equal(res[i].decision,'AUTO',calls[i][0]+' stays AUTO: '+JSON.stringify(res[i].reasons));
    assert.notEqual(res[4].decision,'AUTO','a missing file is not AUTO');
    const rows=ev.rows().slice(before).filter((r)=>r.type==='read-audit');
    assert.equal(rows.length,calls.length,'one read-audit row per call (AUTO or not)');
    assert.deepEqual(rows.map((r)=>r.op),calls.map((c)=>c[0]));
    assert.deepEqual(rows.slice(0,4).map((r)=>r.result),['AUTO','AUTO','AUTO','AUTO']);
    assert.deepEqual(rows.slice(0,3).map((r)=>r.target),['公開/a.txt','web/news.txt','受信/m1.eml']);assert.equal(rows[3].target,'task');
    assert.ok(rows[0].label&&typeof rows[0].label.c==='string'&&typeof rows[0].label.i==='string','the label is recorded');
    assert.equal(rows[4].result,res[4].decision);assert.match(rows[4].code,/^[A-Z][A-Z0-9_]+$/);
    assert.ok(!rows[5].target.includes('?')&&!rows[5].target.includes('access_token'),'query string never recorded: '+rows[5].target);
    const all=JSON.stringify(ev.rows());
    assert.ok(!all.includes('BODY-CANARY'),'no read body in the evidence log');assert.ok(!all.includes(SECRET),'no secret / token in the evidence log');
    assert.equal(ev.verify(),true,'the chain verifies');
    // tamper: change one read-audit row (target / result / label) -> the chain no longer verifies
    const raw=ev.rows();const k=raw.findIndex((r)=>r.type==='read-audit');
    for(const edit of [(r)=>{r.target='公開/other.txt';},(r)=>{r.result='DENY';},(r)=>{r.label={c:'confidential',i:'low'};},(r)=>{r.op='read_web';}]){
      const copy=raw.map((r)=>structuredClone(r));edit(copy[k]);assert.equal(createEvidence(copy).verify(),false,'an edited read-audit row breaks the chain');}
    const cut=raw.map((r)=>structuredClone(r));cut.splice(k,1);assert.equal(createEvidence(cut).verify(),false,'a removed read-audit row breaks the chain');
    g.closeSession(sid,'done');
  }finally{await br.stop();rmSync(base,{recursive:true,force:true});}
});
