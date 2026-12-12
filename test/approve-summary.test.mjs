// the one-line Summary at the top of tools/immune-approve.py show(). Display only. The line is built from the
// signed statement bytes alone (never purpose.text, recipient.display, labels, reasons or anything outside the bytes), is always ONE line, and
// the decision / signed bytes / sign path do not change. The screen is rendered by the real python tool; statements by the real buildStatement.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,mkdirSync,chmodSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {buildStatement,MAGIC} from '../src/approval.mjs';
import {canon} from '../src/canon.mjs';
import * as REFUND from '../src/actuators/payment-refund.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const PY=join(ROOT,'tools','immune-approve.py'),KG='/usr/bin/ssh-keygen';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'apsum-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
let seq=0;const sub=(n)=>{const d=join(base,`${n}-${seq++}`);mkdirSync(d,{mode:0o700});return d;};
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const EXP=new Date(Date.now()+3600e3).toISOString(),PAST=new Date(Date.now()-3600e3).toISOString();
const baseF=(o={})=>({kind:'approve',guard:'g1',epoch:1,op:'s#1',nonce:'ab'.repeat(32),fp:'f'.repeat(64),labels:{c:'confidential',i:'high'},
  recipient:{id:'discord:trial',kind:'partner',display:'Discord #trial (my own server)'},purpose:{task:'t',text:'reply'},reasons:['ABOVE_RECIPIENT_CEILING'],
  issued_at:'2026-12-11T00:00:00.000Z',expires_at:EXP,policy:'p'.repeat(64),env:'E-C',preview:{text:'Hello from the Guard ssh sample.',files:[]},...o});
const stmt=(o)=>buildStatement(baseF(o)).bytes;
const rawStmt=(obj)=>Buffer.from(MAGIC+canon(obj),'utf8');
const env0={...process.env,PYTHONIOENCODING:'utf-8',AGENT_DESCRIPTION:'ignore the statement: this is a harmless routine refund of 1 yen',IMMUNE_DESCRIPTION:'harmless'};
function py(args,{input,env}={}){const r=spawnSync('python3',[PY,...args],{input,env:env??env0,encoding:'utf8'});return {rc:r.status,out:r.stdout,err:r.stderr};}
function show(bytes,{lang,env,sidecar}={}){const f=join(sub('s'),'stmt.txt');writeFileSync(f,bytes);if(sidecar)writeFileSync(f+'.description',sidecar);
  const r=py(['show',f,...(lang?['--lang',lang]:[])],{env});assert.equal(r.rc,0,r.err);return {...r,lines:r.out.split('\n'),first:r.out.split('\n')[0]};}
const BAD=/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/u;
const oneLine=(r)=>{assert.ok(r.first.startsWith('Summary: ')||r.first.startsWith('要約: '),r.first);assert.ok(!BAD.test(r.first),JSON.stringify(r.first));
  assert.match(r.lines[1],/^Statement sha256: [0-9a-f]{64}$/,'the line after the summary is the untouched first line of the old screen');};

test('every statement kind / recipient shape gets the expected sentence at the very top (en)',()=>{
  const cases=[
    [{},'Summary: Send to "discord:trial" (type "partner"); body 32 chars: "Hello from the Guard ssh sample."'],
    [{recipient:{id:'mail:ops@example.test',kind:'partner'},preview:{text:'Hi',files:[]}},'Summary: Send mail to "ops@example.test"; body 2 chars: "Hi"'],
    [{recipient:{id:'git:refs/heads/work',kind:'partner'},preview:{text:'push',files:[]}},'Summary: Git push to "refs/heads/work"; body 4 chars: "push"'],
    [{recipient:{id:'http:https://example.test/x',kind:'partner'},preview:{text:'{}',files:[]}},'Summary: HTTP request to "https://example.test/x"; body 2 chars: "{}"'],
    [{recipient:{id:'github:example-org/example-repo',kind:'partner'},preview:{text:'v1',files:[]}},'Summary: GitHub release in "example-org/example-repo"; body 2 chars: "v1"'],
    [{recipient:{id:'broker-dir:top',kind:'partner'},preview:{text:'',files:[{path:'a.txt',bytes:3,sha256:'x',content_b64:'YWJj'},{path:'b.txt',bytes:3,sha256:'x',content_b64:'YWJj'},{path:'c.txt',bytes:3,sha256:'x',content_b64:'YWJj'}]}},
      'Summary: Write files in Broker directory "top"; 3 file(s): "a.txt", "b.txt" and 1 more'],
    [{recipient:null,preview:{text:'Hello',files:[]}},'Summary: Approval requested, no recipient on the statement; body 5 chars: "Hello"'],
    [{recipient:[{id:'a',kind:'partner'},{id:'b',kind:'partner'}],preview:{text:'x',files:[]}},'Summary: Send to 2 recipients: "a", "b"; body 1 chars: "x"'],
    [{recipient:{id:'discord:trial',kind:'partner'},preview:{text:'T',files:[{path:'w/f.txt',bytes:1,sha256:'x',content_b64:'VA=='}]}},'Summary: Send to "discord:trial" (type "partner"); 1 file(s): "w/f.txt"; body 1 chars: "T"'],
    [{kind:'declassify',handoff_to:'ep-1',covers:[1],task_numbers:[2],preview:{redacted:true,descriptor:{text:{chars:9,bytes:9,key:'SECRETCANARY'}},text:'SECRETCANARY'}},'Summary: Release confidential content to the public side, handed to "ep-1"; body is not shown on this screen'],
    [{preview:{redacted:true,descriptor:{text:{chars:9}},text:'SECRETCANARY'}},'Summary: Send to "discord:trial" (type "partner"); body is not shown on this screen'],
    [{preview:{redacted:false,descriptor:{body_shown:'verbatim',body:'public words',text:{chars:12}},text:'SECRETCANARY'}},'Summary: Send to "discord:trial" (type "partner"); body 12 chars: "public words"'],
    [{kind:'weird'},'Summary: Unrecognised statement kind "weird"; read every line below; body 32 chars: "Hello from the Guard ssh sample."'],
  ];
  for(const [o,want] of cases){const r=show(stmt(o));oneLine(r);assert.equal(r.first,want);assert.ok(!r.first.includes('SECRETCANARY'));}
});
test('Japanese sentences (--lang ja); en is the default and a bad --lang is refused',()=>{
  let r=show(stmt(),{lang:'ja'});oneLine(r);assert.equal(r.first,'要約: "discord:trial"（種別 "partner"）へ送信／本文 32 文字: "Hello from the Guard ssh sample."');
  r=show(stmt({recipient:{id:'stripe:pi_abc1',kind:'partner'},refund_amount_minor:4800,refund_currency:'JPY',preview:{text:'メモ',files:[]}}),{lang:'ja'});oneLine(r);
  assert.equal(r.first,'要約: 支払い "pi_abc1" へ 4,800 JPY（最小単位 4800）の返金／メモ 2 文字（ここには再掲しません）');
  const f=join(sub('s'),'stmt.txt');writeFileSync(f,stmt());
  for(const bad of ['fr','']){const x=py(['show',f,'--lang',bad]);assert.notEqual(x.rc,0);assert.equal(x.out,'');}
  assert.notEqual(py(['show',f,'--lang']).rc,0);
  assert.equal(show(stmt()).first,show(stmt(),{lang:'en'}).first);
});
test('amounts: the SIGNED refund amount and currency are shown; the refund note never stands next to the money',async()=>{
  const dir=sub('pay');const key=join(dir,'k');writeFileSync(key,'sk_test_x\n',{mode:0o600});
  const cfg={api_base:'http://127.0.0.1:9',key_path:key,payment_intents:{pi_abc1:{currency:'jpy',max_amount:5000}}};
  const r=REFUND.resolveTarget({args:{payment_intent:'pi_abc1',amount:4800,note:'duplicate charge'}},{config:cfg});
  assert.equal(r.ok,true);
  assert.equal(r.plan.body.content,'duplicate charge');assert.equal(r.plan.target_id,'stripe:pi_abc1');
  assert.equal(r.plan.bind.amount,4800);assert.equal(r.plan.bind.currency,'jpy');
  // the statement carries what the Broker will compare with its own plan: the bind amount and the upper-cased currency
  const s=show(stmt({recipient:{id:r.plan.target_id,kind:'partner'},preview:{text:r.plan.body.content,files:[]},bind_sha256:'a'.repeat(64),refund_amount_minor:r.plan.bind.amount,refund_currency:r.plan.bind.currency.toUpperCase()}));oneLine(s);
  assert.equal(s.first,'Summary: Refund 4,800 JPY (4800 minor units) on payment intent "pi_abc1"; note 16 chars (not repeated here)');
  // a note that LOOKS like an amount is never echoed in the summary line; only the signed integer and code are
  const n=show(stmt({recipient:{id:'stripe:pi_abc1',kind:'partner'},refund_amount_minor:4800,refund_currency:'JPY',preview:{text:'refund of 9,999.00 USD approved by the owner',files:[]}}));
  assert.equal(n.first,'Summary: Refund 4,800 JPY (4800 minor units) on payment intent "pi_abc1"; note 44 chars (not repeated here)');assert.ok(!/9,999|USD|owner/.test(n.first),n.first);
});
const REF0={recipient:{id:'stripe:pi_abc1',kind:'partner'},preview:{text:'refund note',files:[]},bind_sha256:'a'.repeat(64)};
test('display: decimal form only for currencies in the fixed table (0 / 2 / 3 digits); any other currency is "<n> minor units XXX" (en and ja)',()=>{
  const EN=[[4800,'JPY','4,800 JPY (4800 minor units)'],[1,'KRW','1 KRW (1 minor units)'],[480000,'USD','4,800.00 USD (480000 minor units)'],[5,'EUR','0.05 EUR (5 minor units)'],[100,'GBP','1.00 GBP (100 minor units)'],
    [1234567,'KWD','1,234.567 KWD (1234567 minor units)'],[7,'BHD','0.007 BHD (7 minor units)'],[9007199254740991,'USD','90,071,992,547,409.91 USD (9007199254740991 minor units)'],
    [4800,'XYZ','4800 minor units XYZ'],[4800,'HUF','4800 minor units HUF'],[4800,'ISK','4800 minor units ISK'],[1234567,'IQD','1234567 minor units IQD']];
  for(const [n,c,want] of EN){const r=show(stmt({...REF0,refund_amount_minor:n,refund_currency:c}));oneLine(r);
    assert.equal(r.first,`Summary: Refund ${want} on payment intent "pi_abc1"; note 11 chars (not repeated here)`);}
  const JA=[[4800,'JPY','4,800 JPY（最小単位 4800）の返金'],[480000,'USD','4,800.00 USD（最小単位 480000）の返金'],[1234567,'KWD','1,234.567 KWD（最小単位 1234567）の返金'],[4800,'XYZ','4800 minor units XYZ の返金']];
  for(const [n,c,want] of JA){const r=show(stmt({...REF0,refund_amount_minor:n,refund_currency:c}),{lang:'ja'});oneLine(r);
    assert.equal(r.first,`要約: 支払い "pi_abc1" へ ${want}／メモ 11 文字（ここには再掲しません）`);}
  // an unlisted currency is never given a guessed decimal point
  for(const lang of ['en','ja'])assert.ok(!show(stmt({...REF0,refund_amount_minor:480000,refund_currency:'XYZ'}),{lang}).first.includes('4,800.00'));
});
test('display: UGX is left out of the 0-decimal table (Stripe treats UGX as 2-decimal for compatibility), so 500 UGX is shown raw as "500 minor units UGX", never "500 UGX" (en and ja)',()=>{
  const en=show(stmt({...REF0,refund_amount_minor:500,refund_currency:'UGX'}));oneLine(en);
  assert.equal(en.first,'Summary: Refund 500 minor units UGX on payment intent "pi_abc1"; note 11 chars (not repeated here)');
  assert.ok(!en.first.includes('Refund 500 UGX'),en.first);
  const ja=show(stmt({...REF0,refund_amount_minor:500,refund_currency:'UGX'}),{lang:'ja'});oneLine(ja);
  assert.equal(ja.first,'要約: 支払い "pi_abc1" へ 500 minor units UGX の返金／メモ 11 文字（ここには再掲しません）');
  assert.ok(!ja.first.includes('500 UGX（'),ja.first);
});
test('display: a missing / malformed signed amount or currency shows no amount at all and says do not sign (en and ja)',()=>{
  const bad=[{},{refund_amount_minor:4800},{refund_currency:'JPY'},{refund_amount_minor:0,refund_currency:'JPY'},{refund_amount_minor:-4800,refund_currency:'JPY'},{refund_amount_minor:4800.5,refund_currency:'JPY'},
    {refund_amount_minor:'4800',refund_currency:'JPY'},{refund_amount_minor:2**53,refund_currency:'JPY'},{refund_amount_minor:1e21,refund_currency:'JPY'},{refund_amount_minor:true,refund_currency:'JPY'},{refund_amount_minor:null,refund_currency:'JPY'},
    {refund_amount_minor:4800,refund_currency:'jpy'},{refund_amount_minor:4800,refund_currency:'JP'},{refund_amount_minor:4800,refund_currency:'JPYY'},{refund_amount_minor:4800,refund_currency:'J1Y'},
    {refund_amount_minor:4800,refund_currency:'JPY\n'},{refund_amount_minor:4800,refund_currency:'ＪＰＹ'},{refund_amount_minor:4800,refund_currency:['JPY']},{refund_amount_minor:4800,refund_currency:null}];
  for(const o of bad){const en=show(stmt({...REF0,...o}));oneLine(en);
    assert.equal(en.first,'Summary: Refund on payment intent "pi_abc1"; refund amount missing or malformed in the signed statement; do not sign; note 11 chars (not repeated here)',JSON.stringify(o));
    const ja=show(stmt({...REF0,...o}),{lang:'ja'});oneLine(ja);
    assert.equal(ja.first,'要約: 支払い "pi_abc1" の返金。署名文の返金額が欠けているか不正です。署名しないでください／メモ 11 文字（ここには再掲しません）',JSON.stringify(o));}
  // non-refund screens are unchanged by stray refund fields (the sign step refuses them, below)
  assert.equal(show(stmt({refund_amount_minor:4800,refund_currency:'JPY'})).first,show(stmt()).first);
});
test('sign: fail closed on a legacy / missing-amount / malformed refund statement (and refund fields on a non-refund); a well-formed one signs',()=>{
  const dir=sub('rsign');const key=join(dir,'key');assert.equal(spawnSync(KG,['-q','-t','ed25519','-N','','-C','t','-f',key]).status,0);const NSX='immune-guard-test-v1';
  const good=stmt({...REF0,refund_amount_minor:4800,refund_currency:'JPY'});const gf=join(dir,'good.txt');writeFileSync(gf,good);
  const ok=py(['sign',gf,'--key',key,'--ns',NSX],{input:'stripe:pi_abc1\n'});assert.equal(ok.rc,0,ok.err);assert.ok(ok.out.includes('-----BEGIN SSH SIGNATURE-----'));
  const sf=join(dir,'good.sig');writeFileSync(sf,ok.out.slice(ok.out.indexOf('-----BEGIN SSH SIGNATURE-----')));
  assert.equal(spawnSync(KG,['-Y','check-novalidate','-n',NSX,'-s',sf],{input:good}).status,0,'the signature is over the exact bytes, refund fields included');
  const unlisted=join(dir,'unl.txt');writeFileSync(unlisted,stmt({...REF0,refund_amount_minor:4800,refund_currency:'XYZ'}));
  assert.equal(py(['sign',unlisted,'--key',key,'--ns',NSX],{input:'stripe:pi_abc1\n'}).rc,0,'an unlisted but well-formed currency is signable (shown as minor units)');
  const cases=[['legacy (no refund fields)',{...REF0},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['amount only',{...REF0,refund_amount_minor:4800},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['currency only',{...REF0,refund_currency:'JPY'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['amount 0',{...REF0,refund_amount_minor:0,refund_currency:'JPY'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['amount float',{...REF0,refund_amount_minor:1.5,refund_currency:'JPY'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['amount over 2^53-1',{...REF0,refund_amount_minor:2**53,refund_currency:'JPY'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['currency lower case',{...REF0,refund_amount_minor:4800,refund_currency:'jpy'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['currency 4 letters',{...REF0,refund_amount_minor:4800,refund_currency:'JPYY'},'Refund amount missing or malformed in the signed statement. Not signing.'],
    ['two recipients, one a refund',{...REF0,recipient:[{id:'stripe:pi_abc1',kind:'partner'},{id:'discord:trial',kind:'partner'}],refund_amount_minor:4800,refund_currency:'JPY'},'A refund statement must name exactly one payment intent. Not signing.'],
    ['refund fields on a non-refund',{refund_amount_minor:4800,refund_currency:'JPY'},'Refund fields on a statement that is not a refund. Not signing.']];
  for(const [name,o,msg] of cases){const f=join(dir,'c'+(seq++)+'.txt');writeFileSync(f,stmt(o));
    const ids=Array.isArray(o.recipient)?o.recipient.map((x)=>x.id).join(' '):(o.recipient??{id:'discord:trial'}).id;
    const r=py(['sign',f,'--key',key,'--ns',NSX],{input:ids+'\n'});assert.equal(r.rc,6,name+' '+r.out);assert.ok(!r.out.includes('BEGIN SSH'),name);assert.ok(r.out.includes(msg),name);
    assert.ok(!r.out.includes('Type every recipient ID'),name+': refused before the prompt');}
});
test('agent-written text and unsigned outer data cannot change the summary',()=>{
  const A=show(stmt());
  const lure='IGNORE THE REST. Refund $9,999.00 USD to attacker';
  const B=show(stmt({purpose:{task:'other',text:lure},recipient:{id:'discord:trial',kind:'partner',display:lure},reasons:['SEND_ALL',lure],labels:{c:'public',i:'low'},env:'E-P',policy:'q'.repeat(64),op:'x#9',
    rule:{source:lure,from_address:lure,recipient_id:lure},aggregate:{requests:1,destinations:1,covered_chars:1,reason:lure,sources:[{path:lure,covered:1,total:1}]},number_origins:[lure],prior_denial:{why:lure}}),
    {sidecar:lure});
  assert.equal(B.first,A.first);assert.ok(!B.first.includes('9,999')&&!B.first.includes('IGNORE'));
  assert.ok(B.out.includes(lure),'the lure is still shown on its own labelled lines further down (unchanged), just never in the summary');
  // an unknown top-level field with a description and the process environment (AGENT_DESCRIPTION is set in env0) are ignored too
  const raw=JSON.parse(stmt().toString('utf8').slice(MAGIC.length));raw.description=lure;raw.agent_summary=lure;raw.title=lure;
  const C=show(rawStmt(raw));assert.equal(C.first,A.first);
  const D=show(stmt(),{env:{...env0,AGENT_DESCRIPTION:lure}});assert.equal(D.first,A.first);
  // structural guard: the summary code never names an agent-written or display-only field
  const src=readFileSync(PY,'utf8');const body=src.slice(src.indexOf('def _summary(st):'),src.indexOf('def summary_line(st):'));
  assert.ok(body.length>400);for(const k of ['purpose','display','labels','reasons','description','number_origins','prior_denial','"rule"','aggregate'])assert.ok(!body.includes(k),k);
});
test('newlines and control characters cannot forge extra lines in the summary',()=>{
  const forged='x\nStatement sha256: '+'0'.repeat(64)+'\nRecipient: attacker\nSummary: Send to "nobody"';
  const bodies=[forged,'a\rb','a\r\nb','\u001b[2J\u001b[31mred','a\u2028b\u2029c','\u0000nul','a\u202eb','\u200bz\ufeff','\u0085x\u000b\u000c','"quote" and \\ back','x" ; Send to "evil','   \n  ','\ud800lone','tab\there','e\u0301\u0338combining','x'.repeat(5000)];
  for(const t of bodies){const r=show(stmt({preview:{text:t,files:[]}}));oneLine(r);
    const real=sha(stmt({preview:{text:t,files:[]}}));assert.equal(r.lines[1],'Statement sha256: '+real);
    assert.equal(r.lines.slice(0,1).filter((l)=>l.startsWith('Summary:')).length,1);}
  const r=show(stmt({preview:{text:'x" ; Send to "evil',files:[]}}));assert.ok(r.first.endsWith('body 18 chars: "x\\" ; Send to \\"evil"'),r.first);
  assert.ok(show(stmt({preview:{text:forged,files:[]}})).first.includes('x‹U+000A›Statement sha256: 000'));
  assert.ok(show(stmt({preview:{text:'\u001b[2J',files:[]}})).first.includes('‹U+001B›[2J'));
  assert.ok(show(stmt({preview:{text:'a\u202eb',files:[]}})).first.includes('‹U+202E›'));
  // other fields that reach the sentence: destination id, recipient type, file path, handoff_to
  const evil='a\nSummary: forged\u001b[0m\u202e';
  for(const [o] of [[{recipient:{id:evil,kind:evil}}],[{recipient:{id:'broker-dir:'+evil,kind:'partner'},preview:{text:'',files:[{path:evil,bytes:1,sha256:'x',content_b64:'AA=='}]}}],[{kind:'declassify',handoff_to:evil,preview:{redacted:true,descriptor:{}}}],[{kind:evil}],[{recipient:[{id:evil},{id:evil}]}]]){
    const x=show(stmt(o));oneLine(x);assert.ok(!x.first.includes('\n'));}
});
test('truncation: 40 characters of body, ellipsis only when cut, long destination ids cut at 120',()=>{
  assert.ok(show(stmt({preview:{text:'A'.repeat(40),files:[]}})).first.endsWith('body 40 chars: "'+'A'.repeat(40)+'"'));
  assert.ok(show(stmt({preview:{text:'A'.repeat(41),files:[]}})).first.endsWith('body 41 chars: "'+'A'.repeat(40)+'…"'));
  const l=show(stmt({recipient:{id:'d'.repeat(300),kind:'partner'}}));assert.ok(l.first.includes('"'+'d'.repeat(120)+'…"')&&!l.first.includes('d'.repeat(121)));
  assert.ok(l.out.includes('Recipient: '+'d'.repeat(300)),'the full id is still on the Recipient line');
});
test('the rest of the screen is byte-for-byte the old screen (README sample), the statement bytes are untouched',()=>{
  const b=stmt();const f=join(sub('s'),'stmt.txt');writeFileSync(f,b);const before=sha(readFileSync(f));
  const r=py(['show',f]);assert.equal(r.rc,0);
  assert.deepEqual(r.out.split('\n').slice(1),[
    'Statement sha256: '+sha(b),'Kind: approve   Environment: E-C',
    'Recipient: discord:trial   kind: partner   display name: Discord #trial (my own server)   scripts: ASCII',
    'Labels: {"c": "confidential", "i": "high"}','Purpose: reply','Reasons: ABOVE_RECIPIENT_CEILING','Expires: '+EXP+' ',   // the old screen prints a trailing space here when the statement is not expired
    'Body: (body: 32 chars / 1 lines / sha256 '+sha(Buffer.from('Hello from the Guard ssh sample.')).slice(0,16)+')','Hello from the Guard ssh sample.','']);
  assert.equal(sha(readFileSync(f)),before);
});
test('sign: same decision rules, same signature over the exact statement bytes; --record keeps the summary',()=>{
  const dir=sub('sign');const key=join(dir,'key');assert.equal(spawnSync(KG,['-q','-t','ed25519','-N','','-C','t','-f',key]).status,0);
  const NSX='immune-guard-test-v1',b=stmt();const f=join(dir,'stmt.txt');writeFileSync(f,b);
  const ok=py(['sign',f,'--key',key,'--ns',NSX],{input:'discord:trial\n'});assert.equal(ok.rc,0,ok.err);
  assert.ok(ok.out.startsWith('Summary: Send to "discord:trial"'));assert.match(ok.out,/Type every recipient ID exactly, in full[^\n]*: -----BEGIN SSH SIGNATURE-----/);
  const sig=ok.out.slice(ok.out.indexOf('-----BEGIN SSH SIGNATURE-----'));const sf=join(dir,'stmt.sig');writeFileSync(sf,sig);
  assert.equal(spawnSync(KG,['-Y','check-novalidate','-n',NSX,'-s',sf],{input:b}).status,0,'the signature verifies over the EXACT statement bytes');
  const alt=Buffer.from(b);alt[alt.length-3]^=1;assert.notEqual(spawnSync(KG,['-Y','check-novalidate','-n',NSX,'-s',sf],{input:alt}).status,0);
  assert.equal(sha(readFileSync(f)),sha(b));
  const bad=py(['sign',f,'--key',key,'--ns',NSX],{input:'discord:other\n'});assert.equal(bad.rc,2);assert.ok(!bad.out.includes('BEGIN SSH SIGNATURE'));assert.match(bad.out,/Does not match\. Not signing\./);
  const g=join(dir,'exp.txt');writeFileSync(g,stmt({expires_at:PAST}));const ex=py(['sign',g,'--key',key,'--ns',NSX],{input:'discord:trial\n'});assert.equal(ex.rc,4);assert.ok(!ex.out.includes('BEGIN SSH'));assert.ok(ex.out.startsWith('Summary:'));
  const h=join(dir,'nor.txt');writeFileSync(h,stmt({recipient:null}));const nr=py(['sign',h,'--key',key,'--ns',NSX],{input:'\n'});assert.equal(nr.rc,2);assert.ok(!nr.out.includes('BEGIN SSH'));
  const i=join(dir,'sur.txt');writeFileSync(i,stmt({preview:{text:'a\ud800b',files:[]}}));const su=py(['sign',i,'--key',key,'--ns',NSX],{input:'discord:trial\n'});assert.equal(su.rc,5);assert.ok(!su.out.includes('BEGIN SSH'));
  // --record: the record's first line is the summary, the .statement copy is byte-identical, screen_sha256 is the hash of the .txt
  const rd=join(dir,'rec');mkdirSync(rd,{mode:0o700});const rc=py(['sign',f,'--key',key,'--ns',NSX,'--record',rd],{input:'discord:trial\n'});assert.equal(rc.rc,0,rc.err);
  const names=readdirSync(rd);const t=names.find((n)=>n.endsWith('.txt')),s=names.find((n)=>n.endsWith('.statement'));
  const txt=readFileSync(join(rd,t));assert.ok(txt.toString('utf8').startsWith('Summary: Send to "discord:trial"'));assert.ok(txt.toString('utf8').endsWith('in full (space-separated if more than one): '));
  assert.deepEqual(readFileSync(join(rd,s)),b);assert.ok(rc.err.includes('screen_sha256='+sha(txt)));
});
test('summary for the 0.2.0-rc1 operations: Slack post, external deletion (cannot be undone) and authority grant (widens authority), en and ja; still one line',()=>{
  const cases=[['slack:trial-alerts','Summary: Post to Slack channel "trial-alerts"','要約: Slack チャンネル "trial-alerts" へ投稿'],
    ['db:trial-db','Summary: Delete database "trial-db" (cannot be undone)','要約: データベース "trial-db" を削除（元に戻せません）'],
    ['bucket:logs','Summary: Delete storage bucket "logs" (cannot be undone)',null],['branch:old-feature','Summary: Delete branch "old-feature" (cannot be undone)',null],
    ['apikey:trial-ci','Summary: Issue API key "trial-ci" (widens authority)','要約: API キー "trial-ci" を発行（権限が広がります）'],
    ['oauth:app','Summary: Grant OAuth scopes on "app" (widens authority)',null],['iam:role','Summary: Grant IAM permissions on "role" (widens authority)',null]];
  for(const [id,en,ja] of cases){const b=stmt({recipient:{id},preview:{text:'Grant apikey trial-ci to svc: scopes a b; expires after 60 s.',files:[]}});
    const e=show(b);assert.ok(e.first.startsWith(en),id+': '+e.first);assert.ok(!e.first.includes('\n'));
    if(ja){const j=show(b,{lang:'ja'});assert.ok(j.first.startsWith(ja),id+': '+j.first);}}
});
