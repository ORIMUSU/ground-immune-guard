// Conformance fixture for mail.send (test side only): an in-process SMTP sink on 127.0.0.1 (EHLO, AUTH PLAIN, MAIL, RCPT, DATA)
// that stores each accepted message as <maildir>/<message-id local part>.eml (body as received, CRLF, dot-stuffed).
// The canary is the AUTH password. Behaviours per DATA: 'ok' (stored, 250) | 'error_created' (stored, 451) |
// 'error_not_created' (554, not stored) | 'hang_created' (stored, no reply).
import {createServer} from 'node:net';
import {mkdtempSync,chmodSync,writeFileSync,mkdirSync,readdirSync,readFileSync,renameSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {brokerWith} from './github.release.mjs';
const TO='partner@trial.invalid';
export const fact={name:'chars',limit:500};
export const target={kind:'mail_recipient',id:'mail:'+TO};
export const args=(text)=>({to:TO,subject:'Trial',text});
export const argsOtherTarget=(text)=>({to:'other@trial.invalid',subject:'Trial',text});
async function sink(base,behaviours){const d=mkdtempSync(join(base,'fx-'));chmodSync(d,0o700);const md=join(d,'maildir');mkdirSync(md,{mode:0o700});
  const pw=`smtp-canary-${randomBytes(12).toString('hex')}`;writeFileSync(join(d,'pw'),pw+'\n',{mode:0o600});let n=0;const socks=new Set();
  const srv=createServer((s)=>{socks.add(s);s.on('close',()=>socks.delete(s));s.on('error',()=>{});let buf='',data=null,authed=false;s.write('220 sink\r\n');
    s.on('data',(x)=>{buf+=x.toString('utf8');let i;
      while(data===null&&(i=buf.indexOf('\r\n'))>=0){const l=buf.slice(0,i);buf=buf.slice(i+2);
        if(/^EHLO /.test(l))s.write('250-sink\r\n250 AUTH PLAIN\r\n');
        else if(/^AUTH PLAIN /.test(l)){authed=Buffer.from(l.slice(11),'base64').toString('utf8').split('\0')[2]===pw;s.write(authed?'235 ok\r\n':'535 no\r\n');}
        else if(/^(MAIL FROM|RCPT TO):/.test(l))s.write(authed?'250 ok\r\n':'530 auth\r\n');
        else if(l==='DATA'){s.write('354 go\r\n');data='';}else if(l==='QUIT'){s.end('221 bye\r\n');}else s.write('500 ?\r\n');}
      if(data!==null){data+=buf;buf='';const e=data.indexOf('\r\n.\r\n');if(e<0)return;const msg=data.slice(0,e+2);data=null;
        const beh=behaviours[Math.min(n++,behaviours.length-1)]??'ok';if(beh==='error_not_created'){s.write('554 no\r\n');return;}
        const id=(/^Message-ID: <([0-9a-f]+)@/m.exec(msg)||[])[1]??('x'+n);writeFileSync(join(md,id+'.eml'),msg,{mode:0o600});
        if(beh==='hang_created')return;s.write(beh==='error_created'?'451 later\r\n':'250 queued\r\n');}});});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
  const cfg={smtp_port:srv.address().port,from:'broker@orimusu.invalid',recipients:[TO],password_path:join(d,'pw'),maildir:md};
  const records=()=>{try{return readdirSync(md).filter((f)=>f.endsWith('.eml')).length;}catch{return 0;}};
  return {cfg,pw,records,stop:()=>{srv.close();for(const s of socks)s.destroy();try{renameSync(md,md+'.stopped');}catch{}},
    tamper:async(ref)=>{try{const f=join(md,ref+'.eml');writeFileSync(f,readFileSync(f,'utf8').replace(/\r\n\r\n[\s\S]*$/,'\r\n\r\ntampered at the counterparty\r\n'));return true;}catch{return false;}}};}
export async function counterparty(base,behaviours=['ok']){const k=await sink(base,behaviours);return {ctxFor:()=>({config:k.cfg}),records:k.records,canary:k.pw,stop:k.stop,tamper:k.tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const k=await sink(base,behaviours);return {dir:brokerWith(base,'mail.send',k.cfg),records:k.records,canary:k.pw,stop:k.stop};}
