'use strict';
// Usage:  npm run check-login        (run in the SAME Terminal window/.env the server uses)
// Checks your ADMIN_USERNAME / ADMIN_PASSWORD_HASH settings and whether a password you type matches. Prints no secrets.
try { process.loadEnvFile('.env'); } catch { /* no .env file: use the shell environment */ }
const { load } = require('../src/config');
const { verifyPassword, normalizeUser, safeEqual } = require('../src/auth');
const { askHidden } = require('./prompt');

(async () => {
  let config;
  try { config = load({ ...process.env, SESSION_SECRET: process.env.SESSION_SECRET || 'x'.repeat(32) }); }
  catch (e) { console.error('PROBLEM: ' + e.message); process.exit(1); }
  console.log(`OK: ADMIN_USERNAME is set (${config.adminUser.length} characters). Hash format looks valid.`);
  const user = await askHidden('Username to test (hidden): ');
  const pw = await askHidden('Password to test (hidden): ');
  const userOk = safeEqual(normalizeUser(user), normalizeUser(config.adminUser));
  const passOk = verifyPassword(pw, config.adminHash);
  console.log(`Username matches: ${userOk ? 'YES' : 'NO'}`);
  console.log(`Password matches the hash: ${passOk ? 'YES' : 'NO'}`);
  if (userOk && passOk) console.log('Login with these values will work.');
  else { console.log('Login with these values will FAIL. If the password is NO, generate a new hash with: npm run hash-password'); process.exit(1); }
})();
