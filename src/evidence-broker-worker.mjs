// r44 brokerhmac: worker thread of src/evidence-broker.mjs. Owns the Unix socket to the Broker, forwards one request at a
// time from the Guard's thread and wakes it (Atomics.notify) when the answer line arrives. On any socket error or close,
// it answers {down:true} to the waiting request and to every later one (the client then stays dead: fail closed).
import {workerData} from 'node:worker_threads';
import {connect} from 'node:net';
const {sock,sab,port}=workerData;
const flag=new Int32Array(sab);
const MAX_LINE=8<<20;
let down=false,buf='',waiting=null;const queue=[];
// r50c4 firstcontact: the flag carries the id of the answer just posted (was: a bare 1). The client waits until the flag
// equals ITS request id, so a late notify left over from the previous answer can no longer wake it into an empty port
// (r50c3: wait()->'ok' with no message -> !m -> dead within ms). An answer without a usable id stores -1 (client then reads
// the port and fails closed on the mismatch, as before).
const wake=(msg)=>{port.postMessage(msg);const v=msg&&Number.isInteger(msg.id)&&msg.id>0&&msg.id<=0x7fffffff?msg.id:-1;Atomics.store(flag,0,v);Atomics.notify(flag,0);};
const goDown=()=>{if(down)return;down=true;try{c.destroy();}catch{}if(waiting){const id=waiting;waiting=null;wake({id,down:true});}for(const q of queue.splice(0))wake({id:q.id,down:true});};
const c=connect(sock);
let connected=false;
c.setEncoding('utf8');
c.on('connect',()=>{connected=true;pump();});
c.on('error',goDown);c.on('close',goDown);c.on('end',goDown);
c.on('data',(ch)=>{
  buf+=ch;if(buf.length>MAX_LINE){goDown();return;}
  let i;
  while((i=buf.indexOf('\n'))>=0){
    const line=buf.slice(0,i);buf=buf.slice(i+1);
    let m;try{m=JSON.parse(line);}catch{goDown();return;}
    if(waiting===null||!m||m.id!==waiting){goDown();return;}
    waiting=null;wake(m);pump();
  }
});
function pump(){
  if(down||!connected||waiting!==null||!queue.length)return;
  const q=queue.shift();waiting=q.id;
  c.write(JSON.stringify(q)+'\n');
}
port.on('message',(q)=>{if(down){wake({id:q?.id,down:true});return;}queue.push(q);pump();});
