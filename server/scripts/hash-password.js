'use strict';
// Usage:  npm run hash-password
// You are asked for the passphrase twice; it is typed hidden, so characters like $ ! ` " are safe.
// (Passing it as an argument still works, but the shell can silently change characters like $ and !.)
const { hashPassword, verifyPassword } = require('../src/auth');
const { askHidden } = require('./prompt');

(async () => {
  let pw = process.argv[2];
  if (pw !== undefined) {
    console.error('Note: a passphrase typed on the command line can be altered by the shell ($, !, `, quotes). Prefer running with no argument.');
  } else {
    pw = await askHidden('New password (min 12 characters, hidden): ');
    const again = await askHidden('Type it again to confirm: ');
    if (pw !== again) { console.error('The two entries did not match. Nothing was generated.'); process.exit(1); }
  }
  if (!pw || pw.length < 12) { console.error('Password must be at least 12 characters.'); process.exit(1); }
  const hash = hashPassword(pw);
  if (!verifyPassword(pw, hash)) { console.error('Internal error: generated hash did not verify.'); process.exit(1); }
  console.log(hash);
  console.error('\nCopy the line above (it is the ENTIRE value, starting with "scrypt."). Do not share the password.');
})();
