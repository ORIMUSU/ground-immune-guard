// TEST-ONLY child process: runs s4's conformance counterparty for ONE kind (loopback mock server or Broker-owned directory) OUTSIDE the test
// process. Needed because the Guard's actuator sink call is synchronous: while the test process waits for the Broker, an in-process mock
// could not answer the Broker's request. IPC messages: {op:'args',text} -> {args}; {op:'records'} -> {records}; {op:'stop'} -> exits.
// argv: <s4 root> <kind> <base dir>
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const [S4,kind,base]=process.argv.slice(2);
const H=await import(pathToFileURL(join(S4,'test','conformance','harness.mjs')).href);
const fx=await H.loadFixture(kind);const bc=await fx.brokerCounterparty(base,['ok']);
process.on('message',(m)=>{
  try{
    if(m.op==='args')process.send({id:m.id,args:(fx.mcpArgs??fx.args)(m.text)});
    else if(m.op==='secrets')process.send({id:m.id,secrets:[bc.canary,...(typeof bc.issued==='function'?bc.issued():[])].filter(Boolean)});
    else if(m.op==='records')process.send({id:m.id,records:bc.records()});
    else if(m.op==='stop'){try{bc.stop();}catch{}process.send({id:m.id,stopped:true},()=>process.exit(0));}
  }catch(e){process.send({id:m.id,error:String(e&&e.code||'CHILD_ERROR')});}
});
process.on('disconnect',()=>{try{bc.stop();}catch{}process.exit(0);});
process.send({ready:true,dir:bc.dir});
