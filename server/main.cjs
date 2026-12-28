#!/usr/bin/env node
'use strict';

/*
 * A Minotauris extension process. Read-only port scan for macOS.
 *
 * The host starts this file over stdio and speaks MCP. Newline-delimited JSON
 * (2026-07-28) and Content-Length (2025-11-25) framing are both accepted, and
 * each reply uses the framing of the request it answers.
 *
 * stdout is the wire. Logs go to stderr.
 */

const scanner = require('./scan.cjs');

const SERVER_INFO = { name: 'portreaper-test', version: '0.1.0' };
const PROTOCOL_VERSION = '2025-11-25';
const SUPPORTED_PROTOCOLS = new Set(['2026-07-28', '2025-11-25']);

const TOOLS = [
  {
    name: 'port_scan',
    description:
      'List listening TCP ports on this Mac with process name, pid, executable path, bundle id and process start time. Read only. It never ends a process.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    readOnly: true,
    requiresApproval: false,
  },
  {
    name: 'verify_process',
    description:
      'Check that a pid still belongs to the expected executable path or bundle id. Read only. A pid alone is not an identity.',
    inputSchema: {
      type: 'object',
      properties: {
        pid: {
          type: 'integer',
          minimum: 1,
          description: 'Process id to check.',
        },
        expectedPath: {
          type: 'string',
          description: 'Expected executable path, or app bundle path ending in .app.',
        },
        expectedBundleId: {
          type: 'string',
          description: 'Expected CFBundleIdentifier, for example com.apple.controlcenter.',
        },
      },
      required: ['pid'],
      additionalProperties: false,
    },
    readOnly: true,
    requiresApproval: false,
  },
];

let buffer = Buffer.alloc(0);

function writeMessage(message, framing) {
  const body = JSON.stringify(message);
  if (framing === 'newline') {
    process.stdout.write(body + '\n');
    return;
  }
  process.stdout.write(
    'Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body
  );
}

function respond(id, result, framing) {
  writeMessage({ jsonrpc: '2.0', id: id, result: result }, framing);
}

function fail(id, code, message, framing) {
  writeMessage(
    { jsonrpc: '2.0', id: id, error: { code: code, message: message } },
    framing
  );
}

function errorResult(message) {
  return {
    content: [{ type: 'text', text: message }],
    isError: true,
  };
}

async function callTool(params) {
  const name = params && params.name;
  const args = (params && params.arguments) || {};

  try {
    if (name === 'port_scan') {
      const report = await scanner.portScan();
      return { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] };
    }

    if (name === 'verify_process') {
      const result = await scanner.verifyProcess(args);
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    }

    return errorResult('Unknown tool: ' + String(name));
  } catch (error) {
    process.stderr.write('portreaper-test: tool error: ' + error.message + '\n');
    return errorResult(String(error.message || error));
  }
}

function handle(raw, framing) {
  let message;
  try {
    message = JSON.parse(raw);
  } catch (error) {
    process.stderr.write('portreaper-test: invalid JSON on stdin: ' + error.message + '\n');
    return;
  }

  if (!message || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
    if (message && message.id !== undefined) {
      fail(message.id, -32600, 'Invalid Request', framing);
    }
    return;
  }

  const id = message.id;
  const params = message.params || {};

  // Notifications have no id and must not be answered.
  if (id === undefined || id === null) {
    return;
  }

  switch (message.method) {
    case 'initialize': {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      respond(
        id,
        {
          protocolVersion: SUPPORTED_PROTOCOLS.has(requested) ? requested : PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
        framing
      );
      return;
    }
    case 'ping':
      respond(id, {}, framing);
      return;
    case 'tools/list':
      respond(id, { tools: TOOLS }, framing);
      return;
    case 'tools/call':
      callTool(params).then(function (result) {
        respond(id, result, framing);
      });
      return;
    default:
      fail(id, -32601, 'Method not found: ' + message.method, framing);
  }
}

function drain() {
  for (;;) {
    if (buffer.length === 0) return;

    const head = buffer.subarray(0, Math.min(buffer.length, 16)).toString('ascii');

    if (/^content-length:/i.test(head)) {
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;

      const header = buffer.subarray(0, headerEnd).toString('ascii');
      const match = /Content-Length:\s*(\d+)/i.exec(header);
      if (!match) {
        buffer = buffer.subarray(headerEnd + 4);
        continue;
      }

      const length = Number(match[1]);
      const start = headerEnd + 4;
      if (buffer.length < start + length) return;

      const body = buffer.subarray(start, start + length).toString('utf8');
      buffer = buffer.subarray(start + length);
      handle(body, 'content-length');
      continue;
    }

    if (/^\s*\{/.test(head)) {
      const newline = buffer.indexOf('\n');
      if (newline === -1) return;

      const line = buffer.subarray(0, newline).toString('utf8').trim();
      buffer = buffer.subarray(newline + 1);
      if (line) handle(line, 'newline');
      continue;
    }

    // A partial header or leading whitespace: wait for more bytes.
    if (buffer.length < 16 && /^[a-z\s-]*$/i.test(head)) return;

    // An unknown byte must not wedge the stream.
    buffer = buffer.subarray(1);
  }
}

process.stdin.on('data', function (chunk) {
  buffer = Buffer.concat([buffer, chunk]);
  drain();
});

process.stdin.on('end', function () {
  process.exit(0);
});
