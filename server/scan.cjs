'use strict';

/*
 * Read-only macOS port scan.
 *
 * This module runs two fixed system helpers, lsof and ps, plus plutil to read
 * a bundle id. It uses execFile with an argument list, never a shell, never a
 * user-supplied command. There is no kill, signal or terminate call here.
 */

const { execFile } = require('node:child_process');
const os = require('node:os');

const LSOF = '/usr/sbin/lsof';
const PS = '/bin/ps';
const PLUTIL = '/usr/bin/plutil';

const CMD_TIMEOUT_MS = 8000;
const MAX_BUFFER = 4 * 1024 * 1024;

function run(file, args) {
  return new Promise(function (resolve, reject) {
    execFile(
      file,
      args,
      { timeout: CMD_TIMEOUT_MS, maxBuffer: MAX_BUFFER, encoding: 'utf8' },
      function (error, stdout, stderr) {
        if (error) {
          const detail = (stderr || '').trim();
          reject(new Error(file + ' failed: ' + (detail || error.message)));
          return;
        }
        resolve(stdout);
      }
    );
  });
}

function requireMac() {
  if (process.platform !== 'darwin') {
    throw new Error('This example uses macOS tools (lsof, ps, plutil) and runs on macOS only.');
  }
}

function parseListeners(text) {
  const rows = [];
  const seen = new Set();
  let pid = null;
  let command = null;

  for (const line of text.split('\n')) {
    if (!line) continue;
    const tag = line[0];
    const value = line.slice(1);

    if (tag === 'p') {
      pid = Number(value);
      command = null;
    } else if (tag === 'c') {
      command = value;
    } else if (tag === 'n' && pid) {
      const cut = value.lastIndexOf(':');
      if (cut === -1) continue;
      const address = value.slice(0, cut);
      const port = Number(value.slice(cut + 1));
      if (!Number.isInteger(port) || port <= 0) continue;

      const key = pid + '|' + address + '|' + port;
      if (seen.has(key)) continue;
      seen.add(key);

      rows.push({
        pid: pid,
        processName: command || null,
        address: address,
        port: port,
      });
    }
  }

  return rows;
}

async function readBundleId(executablePath) {
  const marker = '.app/';
  const index = executablePath.indexOf(marker);
  if (index === -1) return { bundlePath: null, bundleId: null };

  const bundlePath = executablePath.slice(0, index + marker.length - 1);
  const plist = bundlePath + '/Contents/Info.plist';
  try {
    const out = await run(PLUTIL, ['-extract', 'CFBundleIdentifier', 'raw', '-o', '-', plist]);
    const id = out.trim();
    return { bundlePath: bundlePath, bundleId: id || null };
  } catch (error) {
    return { bundlePath: bundlePath, bundleId: null };
  }
}

/*
 * Identity is more than a pid. A pid can be reused. We read the executable
 * path from the kernel process table plus the bundle id and the process start
 * time, so a caller can compare all of them before it trusts a pid.
 */
async function processIdentity(pid) {
  let executablePath = '';
  let startedAt = '';

  // lsof -a -p <pid> -d txt -Fn returns the text executable path for that pid
  // only (-a combines the filters with AND). ps comm can return a bare name
  // when the binary was started through PATH, so it is only the fallback.
  try {
    const txt = await run(LSOF, ['-a', '-p', String(pid), '-d', 'txt', '-Fn']);
    for (const line of txt.split('\n')) {
      if (line[0] === 'n' && line.length > 1) {
        executablePath = line.slice(1).trim();
        break;
      }
    }
  } catch (error) {
    executablePath = '';
  }

  if (!executablePath) {
    try {
      const comm = await run(PS, ['-p', String(pid), '-o', 'comm=']);
      executablePath = comm.trim();
    } catch (error) {
      return {
        pid: pid,
        alive: false,
        executablePath: null,
        bundlePath: null,
        bundleId: null,
        startedAt: null,
      };
    }
  }

  try {
    const start = await run(PS, ['-p', String(pid), '-o', 'lstart=']);
    startedAt = start.trim() || null;
  } catch (error) {
    startedAt = null;
  }

  const bundle = await readBundleId(executablePath);

  return {
    pid: pid,
    alive: true,
    executablePath: executablePath || null,
    bundlePath: bundle.bundlePath,
    bundleId: bundle.bundleId,
    startedAt: startedAt,
  };
}

async function portScan() {
  requireMac();

  const out = await run(LSOF, ['-nP', '-iTCP', '-sTCP:LISTEN', '-F', 'pcn']);
  const rows = parseListeners(out);

  const pids = Array.from(new Set(rows.map(function (row) { return row.pid; })));
  const identities = new Map();
  const resolved = await Promise.all(
    pids.map(async function (pid) {
      return [pid, await processIdentity(pid)];
    })
  );
  for (const entry of resolved) identities.set(entry[0], entry[1]);

  const listeners = rows.map(function (row) {
    const identity = identities.get(row.pid) || null;
    return {
      port: row.port,
      address: row.address,
      protocol: 'tcp',
      pid: row.pid,
      processName: row.processName,
      executablePath: identity ? identity.executablePath : null,
      bundlePath: identity ? identity.bundlePath : null,
      bundleId: identity ? identity.bundleId : null,
      startedAt: identity ? identity.startedAt : null,
    };
  });

  listeners.sort(function (a, b) {
    if (a.port !== b.port) return a.port - b.port;
    return a.pid - b.pid;
  });

  return {
    readOnly: true,
    host: os.hostname(),
    scannedAt: new Date().toISOString(),
    listeners: listeners,
    note: 'Read-only scan. This extension has no tool that ends a process.',
  };
}

function normalizePath(value) {
  let p = String(value || '').trim();
  while (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

async function verifyProcess(input) {
  requireMac();

  const args = input || {};
  const pid = Number(args.pid);
  if (!Number.isInteger(pid) || pid <= 0) {
    throw new Error('pid must be a positive integer.');
  }

  const expectedPath = typeof args.expectedPath === 'string' && args.expectedPath.trim()
    ? normalizePath(args.expectedPath)
    : null;
  const expectedBundleId = typeof args.expectedBundleId === 'string' && args.expectedBundleId.trim()
    ? args.expectedBundleId.trim()
    : null;

  if (!expectedPath && !expectedBundleId) {
    throw new Error('Pass expectedPath or expectedBundleId. A pid alone is not an identity.');
  }

  const identity = await processIdentity(pid);
  if (!identity.alive) {
    return {
      pid: pid,
      alive: false,
      verified: false,
      reason: 'No live process with this pid.',
      identity: identity,
    };
  }

  const pathMatches = expectedPath
    ? normalizePath(identity.executablePath) === expectedPath
      || (identity.bundlePath !== null && normalizePath(identity.bundlePath) === expectedPath)
    : null;
  const bundleMatches = expectedBundleId
    ? identity.bundleId === expectedBundleId
    : null;

  const checks = [pathMatches, bundleMatches].filter(function (value) { return value !== null; });
  const verified = checks.length > 0 && checks.every(Boolean);

  return {
    pid: pid,
    alive: true,
    verified: verified,
    checks: {
      expectedPath: expectedPath,
      pathMatches: pathMatches,
      expectedBundleId: expectedBundleId,
      bundleMatches: bundleMatches,
    },
    identity: identity,
  };
}

module.exports = {
  portScan: portScan,
  verifyProcess: verifyProcess,
  parseListeners: parseListeners,
  processIdentity: processIdentity,
};
