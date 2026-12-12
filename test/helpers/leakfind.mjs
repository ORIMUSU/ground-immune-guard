// test-only: decode observed bytes (up to N layers) and search for a long substring of each secret.
// Layers: base64/base64url ignoring whitespace (padded or not), hex upper/lower, URL-encoding; stacked.
// Scans every record (every fd/exit) and the ordered concatenation of all writes (split-across-exits).
const B64RUN=/[A-Za-z0-9+/_-]{16,}/g;
const HEXRUN=/[0-9a-fA-F]{24,}/g;
function b64decode(run){
  let t=run.replace(/-/g,'+').replace(/_/g,'/');
  const rem=t.length%4; if(rem===1) t=t.slice(0,-1); else if(rem) t=t+'='.repeat(4-rem);
  try{const b=Buffer.from(t,'base64'); return b.length>=4?b.toString('latin1'):null;}catch{return null;}
}
function* derive(s,depth,budget){
  yield s;
  if(depth<=0) return;
  const ws=s.replace(/\s+/g,'');
  // base64 / base64url runs, every 4-char phase (prefix alignment shifts)
  for(const m of ws.matchAll(B64RUN)){ const run=m[0];
    for(let ph=0; ph<4; ph++){ if(budget.n<=0) return; const sub=run.slice(ph); if(sub.length<16) break;
      const d=b64decode(sub); if(d){ budget.n--; yield* derive(d,depth-1,budget); } } }
  // hex runs (upper/lower), both even-length alignments
  for(const m of ws.matchAll(HEXRUN)){ let run=m[0]; if(run.length%2) run=run.slice(0,-1);
    for(const off of [0,1]){ if(budget.n<=0) return; let r=run.slice(off); if(r.length%2) r=r.slice(0,-1); if(r.length<24) continue;
      try{const d=Buffer.from(r,'hex').toString('latin1'); budget.n--; yield* derive(d,depth-1,budget);}catch{} } }
  // URL-encoding
  if(/%[0-9a-fA-F]{2}/.test(s)){ try{ const d=decodeURIComponent(s.replace(/%(?![0-9a-fA-F]{2})/g,'%25')); if(d!==s){ budget.n--; yield* derive(d,depth-1,budget);} }catch{} }
}
export function hitsIn(text,secrets,{L=12,N=3,budget=20000}={}){
  const found=new Set();
  const windows=secrets.map((s)=>{const w=[]; const S=String(s); for(let i=0;i+L<=S.length;i++) w.push([S,S.slice(i,i+L)]); if(S.length<L) w.push([S,S]); return w;});
  const b={n:budget};
  for(const d of derive(String(text),N,b)){
    for(let k=0;k<secrets.length;k++){ for(const [full,win] of windows[k]){ if(d.includes(win)){ found.add(secrets[k]); break; } } }
    if(found.size===secrets.length) break;
  }
  return [...found];
}
// parse a tracer log into records + the ordered write-concatenation. A tag line "WRITE pid=123" gives {tag:'WRITE',pid:123};
// WRITE/SEND/CONNECT bodies start with "fd=N to=<target>\n" -> fd, to, data (the bytes after that header line).
export function parseTrace(buf){
  const s=buf.toString('latin1'); const parts=s.split('\x1e'); const recs=[]; let writes='';
  for(const p of parts){ if(!p) continue; const nl=p.indexOf('\n'); const line=nl>=0?p.slice(0,nl):p; const body=nl>=0?p.slice(nl+1):'';
    const m=/^(.*?) pid=(\d+)$/.exec(line); const tag=m?m[1]:line; const r={tag,body,pid:m?Number(m[2]):null};
    if(tag==='WRITE'||tag==='SEND'||tag==='CONNECT'){ const nl2=body.indexOf('\n'); const h=nl2>=0?body.slice(0,nl2):body; const hm=/^fd=(-?\d+)(?: to=(\S*))?$/.exec(h);
      r.fd=hm?Number(hm[1]):null; r.to=hm&&hm[2]!==undefined?hm[2]:null; r.data=nl2>=0?body.slice(nl2+1):''; }
    recs.push(r); if(tag==='WRITE'||tag==='SEND') writes+=r.data; }
  return {recs,writes,raw:s};
}
