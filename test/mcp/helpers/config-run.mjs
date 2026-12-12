// Test helper: behaves like the launcher's config step. argv[2] = config path. Prints ONLY the code line to stderr; stdout empty.
// Goes through the TEST-ONLY seam so that rootUid = the real test uid stands in for root (the fake signer files are owned by the
// test uid; no chown / sudo). The production entry itself is exercised by the production-entry test.
import {startupWithSeams} from './config-seams.mjs';
const r=startupWithSeams(process.argv[2],{ownerUid:process.getuid(),fileOwnerUid:process.getuid(),ancestorUids:[process.getuid(),0],afterLstat:null,rootUid:process.getuid()});
if(!r.ok){process.stderr.write(r.stderr);process.exitCode=r.rc;}
