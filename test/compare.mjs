import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const scanner = require('../server/scan.cjs');

function lsofSet() {
  return new Promise((resolve, reject) => {
    execFile('/usr/sbin/lsof', ['-nP', '-iTCP', '-sTCP:LISTEN', '-F', 'pcn'], (error, stdout) => {
      if (error) {
        reject(error);
        return;
      }
      const set = new Set();
      let pid = null;
      for (const line of stdout.split('\n')) {
        if (!line) continue;
        if (line[0] === 'p') pid = Number(line.slice(1));
        else if (line[0] === 'n' && pid) {
          const cut = line.lastIndexOf(':');
          if (cut !== -1) set.add(pid + ':' + line.slice(cut + 1));
        }
      }
      resolve(set);
    });
  });
}

const listener = spawn(
  process.execPath,
  ['-e', "const s=require('net').createServer();s.listen(0,'127.0.0.1',()=>{console.log(process.pid+' '+s.address().port)})"],
  { stdio: ['ignore', 'pipe', 'inherit'] }
);

const line = await new Promise((resolve, reject) => {
  let buf = '';
  const timer = setTimeout(() => reject(new Error('listener did not start')), 5000);
  listener.stdout.on('data', (chunk) => {
    buf += chunk.toString();
    if (buf.includes('\n')) {
      clearTimeout(timer);
      resolve(buf.trim());
    }
  });
});

try {
  const [pidText, portText] = line.split(' ');
  const pid = Number(pidText);
  const port = Number(portText);

  const report = await scanner.portScan();
  const lsof = await lsofSet();
  const mine = new Set(report.listeners.map((row) => row.pid + ':' + row.port));

  const missing = [...lsof].filter((key) => !mine.has(key));
  const extra = [...mine].filter((key) => !lsof.has(key));

  assert.equal(missing.length, 0, 'scan missed lsof listeners: ' + missing.join(', '));
  assert.equal(extra.length, 0, 'scan returned listeners not in lsof: ' + extra.join(', '));

  const found = report.listeners.find((row) => row.pid === pid && row.port === port);
  assert.ok(found, 'scan did not find the test listener on port ' + port);
  assert.equal(found.executablePath, process.execPath);

  const good = await scanner.verifyProcess({ pid, expectedPath: process.execPath });
  assert.equal(good.alive, true);
  assert.equal(good.verified, true);

  const wrong = await scanner.verifyProcess({ pid, expectedPath: '/bin/does-not-exist' });
  assert.equal(wrong.verified, false);

  console.log('ok: compared ' + report.listeners.length + ' listeners against lsof, sets match');
  console.log('ok: identity check matched ' + found.processName + ' pid ' + pid + ' on port ' + port);
} finally {
  listener.kill('SIGTERM');
  await new Promise((resolve) => listener.on('exit', resolve));
}
