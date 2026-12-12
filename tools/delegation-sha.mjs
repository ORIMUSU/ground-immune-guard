#!/usr/bin/env node
// Print the sha256 id of a well-formed delegation record (or of each record in a JSON array). The Broker looks up a request
// by this id in its own store; the agent only names the id.
import {readFileSync} from 'node:fs';
import {delegationSha,malformed} from '../src/delegation.mjs';
const p=process.argv[2];if(!p){process.stderr.write('usage: node tools/delegation-sha.mjs /abs/delegations.json\n');process.exit(2);}
const raw=JSON.parse(readFileSync(p,'utf8'));const list=Array.isArray(raw)?raw:[raw];let bad=0;
for(const d of list){const m=malformed(d);if(m){process.stderr.write('DELEGATION_MALFORMED '+m+'\n');bad=1;continue;}process.stdout.write(delegationSha(d)+'\n');}
process.exit(bad);
