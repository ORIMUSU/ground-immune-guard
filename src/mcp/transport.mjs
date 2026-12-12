// IMMUNE Guard MCP shell: M1 transport: newline-delimited JSON-RPC over stdio.
// - One message per line. A line longer than maxBytes (default 8 MiB, the Broker's MAX_LINE) is dropped up to its newline and
//   reported ONCE through onOversize (the server answers -32700 with id null). The shell never buffers more than maxBytes.
// - Bytes are decoded as UTF-8 with fatal:true; invalid UTF-8 -> onLine(null,'BAD_UTF8').
// - Empty / whitespace-only lines are ignored. A trailing "\r" is removed.
// - Data left without a final newline when stdin ends is DROPPED (not parsed): a half message is never acted on.
// - stdout carries JSON-RPC only. Nothing else in the shell writes to stdout.
export const MAX_LINE_BYTES=8*1024*1024;
export function createLineReader({onLine,onOversize,maxBytes=MAX_LINE_BYTES}){
  if(typeof onLine!=='function'||typeof onOversize!=='function'||!Number.isInteger(maxBytes)||maxBytes<1)throw Object.assign(new Error('READER_BAD'),{code:'READER_BAD'});
  let chunks=[],size=0,discarding=false;
  const reset=()=>{chunks=[];size=0;};
  function emit(line){
    let s;
    try{s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(line);}catch{onLine(null,'BAD_UTF8');return;}
    if(s.endsWith('\r'))s=s.slice(0,-1);
    if(s.trim()==='')return;
    onLine(s,null);
  }
  function push(buf){
    const b=Buffer.isBuffer(buf)?buf:Buffer.from(buf);
    let start=0;
    for(;;){
      const nl=b.indexOf(0x0a,start);
      const part=nl===-1?b.subarray(start):b.subarray(start,nl);
      if(discarding){
        if(nl===-1)return;
        discarding=false;reset();start=nl+1;continue;
      }
      size+=part.length;
      if(size>maxBytes){
        reset();onOversize();
        if(nl===-1){discarding=true;return;}
        start=nl+1;continue;
      }
      if(part.length)chunks.push(part);
      if(nl===-1)return;
      const line=Buffer.concat(chunks);reset();start=nl+1;
      emit(line);
    }
  }
  /** @returns {boolean} true when unterminated data was dropped */
  function end(){const had=size>0||discarding;reset();discarding=false;return had;}
  return Object.freeze({push,end});
}
/** Attach a server ({handleLine, handleOversize, close}) to a readable/writable pair. Responses are written as one line each. */
export function attachStdio({server,input,output,onClosed=()=>{}}){
  const write=(msg)=>{if(msg!==null&&msg!==undefined)output.write(JSON.stringify(msg)+'\n');};
  const reader=createLineReader({
    onLine:(text,err)=>{Promise.resolve(server.handleLine(text,err)).then(write,()=>write(server.internalErrorResponse()));},
    onOversize:()=>write(server.handleOversize()),
  });
  input.on('data',(b)=>reader.push(b));
  let closed=false;
  const finish=()=>{if(closed)return;closed=true;reader.end();server.close();onClosed();};
  input.on('end',finish);input.on('close',finish);input.on('error',finish);
  return Object.freeze({close:finish});
}
