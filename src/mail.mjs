// Minimal RFC 5322 header reader for guard-side recipient_rule resolution (DA C-2). Only From is used.
export function parseMail(buf){
  const s=buf.toString('utf8').replace(/^\uFEFF/,'');const idx=s.search(/\r?\n\r?\n/);const head=idx<0?s:s.slice(0,idx);const body=idx<0?'':s.slice(idx).replace(/^\r?\n\r?\n/,'');
  const headers={};let last=null;let fromLike=0;
  for(const line of head.split(/\r?\n/)){
    if(/^[ \t]/.test(line)&&last){headers[last][headers[last].length-1]+=' '+line.trim();continue;}
    // REVIEW R2-5: WSP before the colon is obsolete-but-accepted syntax (RFC 5322 §4.5.3) — "From :" IS a From header
    const m=/^([!-9;-~]+)[ \t]*:[ \t]*(.*)$/.exec(line);
    if(!m){if(/^[ \t]*from\b/i.test(line))fromLike++;last=null;continue;}   // e.g. an mbox "From " line in the header block
    last=m[1].toLowerCase();(headers[last]??=[]).push(m[2]);
  }
  return {headers,body,fromLike};
}
/** same as /^[^\s<>,]+@[^\s<>,]+$/.test(t) (11/24: that form backtracks quadratically on a long run of '@' with a bad
 *  last character (timings: eval/r16-probes/SELF-MEASURE.md) and the From header comes from received mail): no whitespace / < > , anywhere, and an
 *  '@' with at least one character on each side. Equivalence: da-review-logs/r17/scratch/mail-eq.mjs . */
export function bareAddr(t){if(!/^[^\s<>,]+$/.test(t))return false;const i=t.indexOf('@',1);return i>=1&&i<=t.length-2;}
/** exactly one From header with exactly one <addr> or bare addr; otherwise null (fail closed).
 *  An unquoted comma in the display name does not hide a single well-formed <addr>
 *  (the common "Last, First <addr>" form). A second mailbox in the same value still returns null. */
export function fromAddress(buf){
  const {headers,fromLike}=parseMail(buf);const f=headers['from'];if(!f||f.length!==1||fromLike)return null;   // 2+ From -> refuse
  const v=f[0];const angle=[...v.matchAll(/<([^<>\s]+)>/g)];
  if(angle.length===1){
    const a=angle[0][1];if(!bareAddr(a))return null;
    // strip quoted strings, simple comments, and this angle-addr; any leftover mailbox means a list / second addr
    const rest=v.replace(/"[^"]*"/g,' ').replace(/\([^()]*\)/g,' ').replace(angle[0][0],' ');
    if([...rest.matchAll(/[^\s<>,;]+@[^\s<>,;]+/g)].some(m=>bareAddr(m[0])))return null;
    return a.toLowerCase()===a?a:a; // exact match against registry (no folding)
  }
  const a=angle.length===0&&bareAddr(v.trim())?v.trim():null;
  if(!a||/,/.test(v.replace(/"[^"]*"/g,'')))return null;
  return a.toLowerCase()===a?a:a; // exact match against registry (no folding)
}
