#!/usr/bin/env python3
"""immune-approve (DA §4-4): the signer-side tool. Parses the statement bytes ITSELF and shows them (S13);
signs only after the approver types EVERY recipient ID in full (space separated, exact), after seeing the full
recipient(s), the From rule (T6), labels, purpose, body and the full content of every file (control chars shown as
‹U+XXXX›). Expired statements are refused. python3 stdlib only. (REVIEW M4)
  immune-approve.py show STATEMENT_FILE
  immune-approve.py sign STATEMENT_FILE --key KEYFILE [--ns immune-guard-approve-v1]
  --record DIR (r52, show and sign): keep the EXACT bytes this screen wrote to the terminal (everything up to and
    including the prompt; not the typed reply and not the signature) in DIR/screen-<statement sha16>-<ms>.txt (0600,
    created exclusively), a copy of the statement bytes next to it, and print "screen_sha256=<hex> record=<path>" on
    stderr. The Guard keeps HMAC(K, that sha256) in evidence (approve(..., {screenSha})); the owner can check an exported
    record against it (tools/guard-webhook-owner.mjs verify-screen). DIR must be owned by you with no group/other bits.
"""
import sys, json, subprocess, unicodedata, hashlib, base64, datetime, re
MAGIC = "IMMUNE-APPROVAL-v1\n"
# REVIEW R2-4: everything that does not print as itself is shown as ‹U+XXXX›: controls/format (Cc Cf Zl Zp),
# lone surrogates (Cs), private use (Co), unassigned (Cn), every space other than U+0020 (Zs, incl. U+3000 — decided:
# shown, since a full-width space is indistinguishable from padding), default-ignorable fillers that Unicode files
# as letters/marks (U+3164 HANGUL FILLER etc.), and right-to-left letters/digits (bidi R, AL, AN) which can reorder
# the line around them. Runs of 2+ blank lines become ‹blank×N›, runs of 8+ spaces ‹spaces×N›.
IGNORABLE = set([0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0x180E]) | set(range(0x180B, 0x1810)) \
    | set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0)) | set(range(0x1D173, 0x1D17B)) | set(range(0xE0000, 0xE0080))
def esc_char(ch):
    o = ord(ch)
    if ch == "\n": return ch
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") or (cat == "Zs" and ch != " ") or o in IGNORABLE \
            or unicodedata.bidirectional(ch) in ("R", "AL", "AN") or o == 0xFFFD:
        return "‹U+%04X›" % o
    return ch
def esc_marks(ln):
    # overlay / enclosing combining marks (strike-through etc.) and a 3rd+ stacked mark are shown as ‹U+XXXX›
    run = 0
    for ch in ln:
        if unicodedata.category(ch) in ("Mn", "Me") and ord(ch) not in IGNORABLE:
            run += 1
            if unicodedata.category(ch) == "Me" or unicodedata.combining(ch) == 1 or run > 2:
                yield "‹U+%04X›" % ord(ch); continue
        else:
            run = 0
        yield esc_char(ch)
def _blankish(ln):
    # a line with nothing that prints: spaces, tabs, CR, other Zs, format chars, ignorable fillers
    return all(c in " \t\r" or unicodedata.category(c) in ("Zs", "Cf") or ord(c) in IGNORABLE for c in ln)
def esc(s):
    out, run, hidden = [], 0, 0
    def flush():
        if run >= 2: out.append("‹blank×%d%s›" % (run, " (%d whitespace/CR/invisible-only)" % hidden if hidden else ""))
        elif run == 1: out.append("" if not hidden else "‹blank line (whitespace/CR/invisible only)›")
    for ln in str(s).split("\n"):
        if _blankish(ln):
            run += 1; hidden += 1 if ln else 0; continue
        flush(); run = hidden = 0
        t = "".join(esc_marks(ln))
        out.append(re.sub(r" {8,}", lambda m: "‹spaces×%d›" % len(m.group(0)), t))
    flush()
    return "\n".join(out)
def has_surrogate(s): return any(0xD800 <= ord(c) <= 0xDFFF for c in str(s))
def stats(s):
    s = str(s); enc = s.encode("utf-8", "surrogatepass")
    return "(body: %d chars / %d lines / sha256 %s)" % (len(s), s.count("\n") + 1 if s else 0, hashlib.sha256(enc).hexdigest()[:16])
def scripts(s):
    k = set()
    for ch in str(s):
        if ch.isascii(): k.add("ASCII")
        else:
            n = unicodedata.name(ch, "UNKNOWN").split(" ")[0]; k.add(n)
    return ",".join(sorted(k))
def load(path):
    b = open(path, "rb").read()
    s = b.decode("utf-8")
    if not s.startswith(MAGIC): raise SystemExit("BAD_STATEMENT")
    return b, json.loads(s[len(MAGIC):])
def _has_lone(b):
    st = json.loads(b.decode("utf-8")[len(MAGIC):])
    def walk(x):
        if isinstance(x, str): return has_surrogate(x)
        if isinstance(x, dict): return any(walk(k) or walk(v) for k, v in x.items())
        if isinstance(x, list): return any(walk(v) for v in x)
        return False
    return walk(st)
def recips(st):
    r = st.get("recipient")
    if isinstance(r, list): return [x for x in r if isinstance(x, dict)]
    if isinstance(r, dict): return [r]
    return []
def recip_ids(st): return [str(x.get("id", "")) for x in recips(st)]
def expired(st):
    try:
        exp = datetime.datetime.fromisoformat(str(st.get("expires_at")).replace("Z", "+00:00"))
    except Exception:
        return True
    return datetime.datetime.now(datetime.timezone.utc) >= exp
def show(path):
    b, st = load(path)
    print("Statement sha256:", hashlib.sha256(b).hexdigest())
    print("Kind:", esc(st.get("kind")), "  Environment:", esc(st.get("env")))
    rs = recips(st)
    if not rs: print("Recipient: (none)")
    for r in rs:
        print("Recipient:", esc(r.get("id")), "  kind:", esc(r.get("kind")), "  display name:", esc(r.get("display")), "  scripts:", scripts(r.get("id", "")))
    rule = st.get("rule")
    if isinstance(rule, dict):
        print("How the destination was chosen: From (I=low) of %s: %s → %s" % (esc(rule.get("source")), esc(rule.get("from_address")), esc(rule.get("recipient_id"))))
    ag = st.get("aggregate")
    if isinstance(ag, dict):
        print("[Totals] confidential fragments leaving this session: %s requests / %s destinations / %s characters in all (%s)" % (esc(ag.get("requests")), esc(ag.get("destinations")), esc(ag.get("covered_chars")), esc(ag.get("reason"))))
        for x in ag.get("sources") or []:
            if isinstance(x, dict): print("   Source file:", esc(x.get("path")), "  chars released %s / of %s" % (esc(x.get("covered")), esc(x.get("total"))))
    print("Labels:", esc(json.dumps(st.get("labels"), ensure_ascii=False)))
    print("Purpose:", esc((st.get("purpose") or {}).get("text")))
    print("Reasons:", esc(",".join(st.get("reasons") or [])))
    print("Expires:", esc(st.get("expires_at")), "(EXPIRED)" if expired(st) else "")
    if st.get("kind") == "declassify":
        print("Handoff to:", esc(st.get("handoff_to")), "  covers:", esc(st.get("covers")), "  task numbers:", esc(st.get("task_numbers")))
    pv = st.get("preview") or {}
    if pv.get("redacted") is True or (pv.get("redacted") is False and isinstance(pv.get("descriptor"), dict) and (pv.get("descriptor") or {}).get("body_shown") == "verbatim"):
        # r6 (FOEI-9): declassify / tainted-session screens carry a non-leaking descriptor, never the raw text
        # r12: except a public write from a tainted/confidential session: that body is shown verbatim (body_shown) with esc()
        d = pv.get("descriptor") or {}
        t = d.get("text") or {}
        if "scope_digest" in d:
            print("Scope:", esc(d.get("scope_digest")), "  this approval publishes this scope only")
        if "bound_scope_digest" in d:
            print("Scope:", esc(d.get("bound_scope_digest")), "  same body and destinations as an already-approved declassify; no files")
        if d.get("body_shown") == "verbatim":
            # r12: the body that will be written to the public side, every character (no digit / length masking)
            print("Body (the public-side text, shown in full, unredacted; invisible or direction-changing characters as ‹U+XXXX›): %s chars / %s bytes / %s lines / keyed hash %s" % (esc(t.get("chars")), esc(t.get("bytes")), esc(t.get("lines", "-")), esc(str(t.get("key", ""))[:16])))
            print("---- body begins ----\n" + esc(d.get("body", "")) + "\n---- body ends ----")
        else:
            print("Body: not shown (confidential). %s chars / %s bytes / %s lines / keyed hash %s" % (esc(t.get("chars")), esc(t.get("bytes")), esc(t.get("lines", "-")), esc(str(t.get("key", ""))[:16])))
        if "pinned_numbers_present" in d:
            print("Task-pinned numbers present in the body:", esc(d.get("pinned_numbers_present")))
        for x in d.get("confidential_sources") or []:
            if isinstance(x, dict): print("   Overlap with a confidential source:", esc(x.get("path")), "  %s chars matched / of %s" % (esc(x.get("matched_chars")), esc(x.get("total_chars"))))
        if "structure" in d:
            print("---- shape (only task-pinned numbers are shown; everything else is length only) ----")
            for line in d.get("structure") or []: print(esc(line))
            print("---- end ----")
        print("Destinations:", esc(d.get("destinations", d.get("destination"))), "  Files:", esc(d.get("files")))
        if "write_targets" in d:
            # r7: the actual write scope of the E-P side (targets, one write each, keyed digest of the bound body)
            print("Writes: %s (once per target; the written text must match the body above, character for character)  keyed body hash %s" % (esc(d.get("write_count")), esc(str(d.get("write_body_key", ""))[:16])))
            for w in d.get("write_targets") or []: print("   Write target:", esc(w))
            if d.get("write_target_withheld"):
                # r9: no guard-derived target, because the screen does not show every fact of the body
                print("   (no write target was named, and the body has redacted numbers, confidential overlap, or numbers from a confidential source (r13: SECRET_NUMBER), so it cannot be written to the public side: %s)" % esc(d.get("write_target_withheld")))
            dv = d.get("write_derivable")
            if dv:
                # r8: the derivable range (closed set; the approver judges what the E-P side may put into public)
                if d.get("write_target_derived"): print("   (no write target was named, so only the one place the Guard chose)")
                print("Writable content: a contiguous part of the body above (aligned to sentence or line breaks; %s breaks, %s characters or more, or the whole). Partial writes must not overlap." % (esc(dv.get("segments")), esc(dv.get("min_chars"))))
                print("   Differences treated as the same: whitespace %s and leading markers %s only. No letters, digits or symbols may be added." % (esc(dv.get("whitespace")), esc(dv.get("line_markers"))))
                if dv.get("written") == "approved-bytes-verbatim":
                    print("   What is written: the exact bytes of that part of the approved body (leading/trailing whitespace stripped. CSV joins cells with \",\" and newlines, as-is. The agent's choice of whitespace or markers is not written.)")
                else:
                    print("   What is written: that part of the approved body, normalized with a fixed formatter (the agent's choice of whitespace or markers is not written.)")
                # r9-prep: non-default derivation options and declared parts (indices only)
                if dv.get("fold") == "ascii-fw": print("   Full-width ASCII (U+FF01-FF5E) and half-width (U+0021-007E) are treated as the same (comparison only; what is written is the approved body's characters)")
                if isinstance(dv.get("csv"), dict): print("   CSV: %s rows x %s columns. A part may be contiguous header-preserving rows x contiguous columns only (must not overlap)." % (esc(dv["csv"].get("rows")), esc(dv["csv"].get("cols"))))
                if dv.get("policy") == "once": print("   A partial write is allowed once under this approval")
                if dv.get("policy") == "declared": print("   A partial write is allowed only for the parts listed below (any other part is refused)")
                if dv.get("shown_partials"): print("   r13: the body above is shown in full, so an undeclared part (a contiguous, break-aligned span) may also be written. Refused if a dropped part contains negation-like words (not, no, never, un-, non-, ない, ません, 不, 非, 無, 未, 否, etc.)")
                if dv.get("choose_target"): print("   r13: instead of the one place the Guard chose, the agent may pick a single write target after approval (under 作業/公開/; refused if the name has a confidential number or overlap). Once in total.")
                if dv.get("unit") == "clause": print("   Breaks: after sentences, and also immediately after an ideographic comma (、), comma, semicolon or colon (%s breaks)" % esc(dv.get("unit_segments")))
                for pp in dv.get("parts") or []:
                    print("   Declared part: %s ← %s" % (esc(pp.get("to")), esc(pp.get("part"))))
            pm = d.get("write_part_map")
            if pm:
                # r9: which parts are written / not written (lengths and counts only; no content)
                keys = pm.get("keys") or {}
                if pm.get("kind") == "segments":
                    for sg in pm.get("segments") or []:
                        print("   Break %s (%s chars): %s" % (esc(sg.get("seg")), esc(sg.get("chars")), "write → " + esc(sg.get("written_by")) if sg.get("written_by") else "do not write"))
                else:
                    print("   CSV %s rows x %s columns" % (esc(pm.get("rows")), esc(pm.get("cols"))))
                    for pp in pm.get("parts") or []: print("   %s: %s cells" % (esc(pp.get("to")), esc(pp.get("cells"))))
                dr = pm.get("dropped") or {}
                print("   Parts not written: %s (%s numeric tokens, %s negation-like word(s); indicative)" % (esc("%s breaks, %s chars" % (dr.get("segments"), dr.get("chars")) if pm.get("kind") == "segments" else "%s cells" % dr.get("cells")), esc(dr.get("numeric_tokens")), esc(dr.get("negation_like"))))
                if dr.get("negation_like"): print("   Note: a part that will not be written contains negation-like words. Check that the meaning is unchanged and that it still matches the request.")
                for k, v in keys.items(): print("   Keyed hash of part %s: %s" % (esc(k), esc(str(v)[:16])))
    else:
        print("Body:", stats(pv.get("text", "")) + "\n" + esc(pv.get("text", "")))
    for f in pv.get("files", []):
        print("File:", esc(f.get("path")), f.get("bytes"), "bytes sha256", esc(f.get("sha256")))
        try:
            raw = base64.b64decode(f.get("content_b64", ""), validate=True)
            body = raw.decode("utf-8", errors="surrogateescape")   # bad bytes -> U+DCxx -> shown as ‹U+DCxx›
        except Exception:
            body = "‹unreadable content›"
        print("---- content ----", stats(body) + "\n" + esc(body) + "\n---- end ----")
    return b, st
class _Tee:
    """r52: every str printed is encoded ONCE (stdout's own encoding, errors=backslashreplace as configured below) and the
    same bytes go to the terminal and to the record, so the record is byte-identical to what the screen received."""
    def __init__(self, real):
        self.real, self.buf = real, bytearray()
        self.enc = real.encoding or "utf-8"
    def write(self, s):
        b = str(s).encode(self.enc, "backslashreplace"); self.buf += b
        self.real.flush(); self.real.buffer.write(b); self.real.buffer.flush(); return len(s)
    def flush(self): self.real.flush()
    @property
    def encoding(self): return self.enc
def _record_open(argv):
    if "--record" not in argv: return None
    import os, stat
    d = argv[argv.index("--record") + 1]
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077): raise SystemExit("RECORD_DIR_BAD")
    return d
def _record_close(d, tee, stmt_bytes):
    import os, time
    sha_stmt = hashlib.sha256(stmt_bytes).hexdigest()[:16]
    base = os.path.join(d, "screen-%s-%d" % (sha_stmt, int(time.time() * 1000)))
    for suffix, data in ((".txt", bytes(tee.buf)), (".statement", stmt_bytes)):
        fd = os.open(base + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try: os.write(fd, data); os.fsync(fd)
        finally: os.close(fd)
    h = hashlib.sha256(bytes(tee.buf)).hexdigest()
    sys.stderr.write("screen_sha256=%s record=%s.txt\n" % (h, base)); sys.stderr.flush()
    return h
def main(argv):
    if len(argv) < 2: raise SystemExit(__doc__)
    cmd, path = argv[0], argv[1]
    rec = _record_open(argv)
    tee = None
    if rec is not None:
        tee = _Tee(sys.stdout); sys.stdout = tee
    try:
        return _main(cmd, path, argv, rec, tee)
    finally:
        if tee is not None and sys.stdout is tee: sys.stdout = tee.real
def _main(cmd, path, argv, rec, tee):
    def stop_tee(b):
        if tee is not None and sys.stdout is tee:
            sys.stdout = tee.real; _record_close(rec, tee, b)
    if cmd == "show":
        b, st = show(path); stop_tee(b); return 0
    if cmd == "sign":
        key = argv[argv.index("--key") + 1]
        ns = argv[argv.index("--ns") + 1] if "--ns" in argv else "immune-guard-approve-v1"
        b, st = show(path)
        if expired(st): print("This statement has expired. Not signing."); stop_tee(b); return 4
        if _has_lone(b): print("Unpaired surrogate in the screen text. Not signing.") ; stop_tee(b); return 5
        want = recip_ids(st)
        if not want or any(not w for w in want): print("No recipients. Not signing.") ; stop_tee(b); return 2
        sys.stdout.write("Type every recipient ID exactly, in full (space-separated if more than one): "); sys.stdout.flush()
        stop_tee(b)   # r52: the record ends with the prompt (the typed reply and the signature are not screen output)
        typed = sys.stdin.readline().rstrip("\n").split(" ")
        if typed != want: print("Does not match. Not signing."); return 2
        r = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", ns, "-q"], input=b, capture_output=True)
        if r.returncode != 0: print("Signing failed"); return 3
        sys.stdout.write(r.stdout.decode()); return 0
    raise SystemExit(__doc__)
if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.exit(main(sys.argv[1:]))
