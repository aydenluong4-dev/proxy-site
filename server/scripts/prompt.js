'use strict';
// Reads a line from the terminal without echoing it, so passwords never show on screen or in shell history.
function askHidden(question) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      // Piped input (tests/automation): read all of stdin once, hand out one line per call.
      if (!askHidden.lines) {
        let buf = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (d) => { buf += d; });
        process.stdin.on('error', reject);
        process.stdin.on('end', () => { askHidden.lines = buf.split(/\r?\n/); askHidden.waiters.splice(0).forEach((w) => w()); });
        askHidden.waiters = [];
      }
      const take = () => resolve(askHidden.lines.length ? askHidden.lines.shift() : '');
      if (askHidden.lines) take(); else askHidden.waiters.push(take);
      return;
    }
    process.stdout.write(question);
    let pw = '';
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding('utf8');
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n' || c === '\u0004') {
          process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', onData);
          process.stdout.write('\n'); return resolve(pw);
        }
        if (c === '\u0003') { process.stdin.setRawMode(false); process.stdout.write('\n'); process.exit(130); }
        if (c === '\u007f' || c === '\b') pw = pw.slice(0, -1); else pw += c;
      }
    };
    process.stdin.on('data', onData);
  });
}
module.exports = { askHidden };
