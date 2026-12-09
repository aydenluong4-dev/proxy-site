'use strict';
// npm run setup: creates server/.env and prints the two values to paste into Render.
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const { hashPassword } = require('../src/auth');
const { askHidden } = require('./prompt');
(async () => {
  const file = path.join(__dirname, '..', '.env');
  if (fs.existsSync(file)) { console.error('server/.env already exists. Delete it first to start over.'); process.exit(1); }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const user = await new Promise((r) => rl.question('Username: ', r));
  rl.close();
  const pw = await askHidden('Password (12+ characters, hidden): ');
  if (!user.trim() || pw.length < 12 || pw !== await askHidden('Again: ')) { console.error('Empty username, short password or mismatch. Nothing saved.'); process.exit(1); }
  const lines = `ADMIN_USERNAME=${user.trim()}\nADMIN_PASSWORD_HASH=${hashPassword(pw)}\n`;
  fs.writeFileSync(file, lines + `SESSION_SECRET=${crypto.randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
  console.log('\nSaved server/.env. Paste these two into Render > Environment:\n\n' + lines);
  process.exit(0);
})();
