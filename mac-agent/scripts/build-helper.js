'use strict';
// Builds the native input helper for this platform:
//   macOS:   helper/input-helper.swift -> bin/input-helper      (needs Xcode Command Line Tools)
//   Windows: helper/input-helper.cs    -> bin/input-helper.exe  (uses the C# compiler that ships with Windows' .NET Framework 4.x)
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');

function findCsc() {
  const win = process.env.WINDIR || process.env.SystemRoot || 'C:\\Windows';
  const candidates = ['Framework64', 'Framework'].map((d) => path.join(win, 'Microsoft.NET', d, 'v4.0.30319', 'csc.exe'));
  return candidates.find((p) => fs.existsSync(p));
}

if (process.platform === 'darwin') {
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  const r = spawnSync('swiftc', ['-O', '-o', path.join(root, 'bin', 'input-helper'), path.join(root, 'helper', 'input-helper.swift')], { stdio: 'inherit' });
  if (r.status !== 0) console.warn('\n[helper] Could not compile the input helper. Run:  xcode-select --install   then:  npm run build-helper');
} else if (process.platform === 'win32') {
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  const csc = findCsc();
  if (!csc) {
    console.warn('\n[helper] Could not find csc.exe (.NET Framework 4.x). Turn on ".NET Framework 4.8 Advanced Services" in "Turn Windows features on or off", then run:  npm run build-helper');
  } else {
    const r = spawnSync(csc, ['/nologo', '/optimize+', '/target:exe', '/platform:anycpu', `/out:${path.join(root, 'bin', 'input-helper.exe')}`, path.join(root, 'helper', 'input-helper.cs')], { stdio: 'inherit' });
    if (r.status !== 0) console.warn('\n[helper] Could not compile the input helper. Run:  npm run build-helper   and check the errors above.');
  }
} else {
  console.log('[helper] skipped: only macOS and Windows are supported');
}
process.exit(0);
