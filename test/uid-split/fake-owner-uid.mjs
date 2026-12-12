// Test harness only (no sudo): loaded with `node --import` so that process.getuid() answers a DIFFERENT uid only while the
// git.push actuator's openTok() is on the stack. The token file (owned by the real uid, mode 0600) then looks owned by another
// uid to exactly the owner check `st.uid!==process.getuid()`, and to nothing else (the helper-owner check in httpsConf runs
// outside openTok and sees the real uid). This isolates the owner refusal, which a real second uid cannot (a 0600 file of
// another uid cannot even be opened; a readable one also fails the mode check).
const real=process.getuid.bind(process);
process.getuid=function getuid(){return /\bat openTok\b/.test(new Error().stack??'')?real()+4242:real();};
