// Local, credential-free demo. Run after installing the package in this directory.
try{await import('@ground/immune-guard');}
catch(e){if(e&&e.code==='ERR_MODULE_NOT_FOUND'){
  console.error('demo.mjs needs the installed npm package @ground/immune-guard (it is not in this git checkout).\n'+
    'This file is not part of the npm package either: in the directory that holds it, run `npm init -y` and `npm install --offline --ignore-scripts /path/to/ground-immune-guard-0.1.0-preview.4.tgz`\n'+
    '(download and checksum steps: README "Try it: Guard CLI"), then run `node demo.mjs` again.\n'+
    'For the Linux Discord pack demo from a clone, run:  node examples/loopback-demo.mjs');process.exit(2);}throw e;}
await import('./examples/first-operation.mjs');
await import('./examples/github-shadow.mjs');
