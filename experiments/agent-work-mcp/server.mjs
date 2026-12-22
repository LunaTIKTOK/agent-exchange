// SPDX-License-Identifier: MIT
import { constants, closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { isAbsolute } from 'node:path';
let phase = 'SDK_SERVER_IMPORT';

try {
const { McpServer } = await import('@modelcontextprotocol/server');
if (typeof McpServer !== 'function') throw new Error();
phase = 'SDK_STDIO_IMPORT';
const { serveStdio } = await import('@modelcontextprotocol/server/stdio');
if (typeof serveStdio !== 'function') throw new Error();
phase = 'ZOD_IMPORT';
const { z } = await import('zod/v4');
if (!z || typeof z.strictObject !== 'function') throw new Error();
phase = 'VERIFIER_IMPORT';
const { createVerifier, MAX_BUNDLE, SCOPE } = await import('./verifier.mjs');
if (typeof createVerifier !== 'function') throw new Error();
phase = 'SCHEMA_SETUP';

const MAX_ANCHOR = 16 * 1024;
const hex = z.string().regex(/^[0-9a-f]{64}$/);
const rootKey = z.string().regex(/^302a300506032b6570032100[0-9a-f]{64}$/);
const tip = epoch => z.strictObject({ digest: hex, epoch: z.literal(epoch) });
const voter = id => z.strictObject({ id: z.literal(id), key: rootKey });
const anchorSchema = z.strictObject({
  generationTip: tip(2),
  root: z.strictObject({
    owner: rootKey,
    voters: z.tuple([voter('v0'), voter('v1'), voter('v2'), voter('v3')])
  }),
  workTips: z.tuple([tip(1), tip(1)])
});

function requireValid(condition) {
  if (!condition) throw new Error('Invalid anchor configuration.');
}

function readAnchor(args) {
  phase = 'ANCHOR_ARGUMENTS';
  const [flag, path] = args;
  requireValid(args.length === 2 && flag === '--anchor' && typeof path === 'string' &&
    path.isWellFormed() && isAbsolute(path) && !path.includes('\0') &&
    !/^[\\/]{2}/.test(path));
  if (process.platform === 'win32') {
    requireValid(/^[A-Za-z]:[\\/]/.test(path) && !path.slice(2).includes(':'));
  }

  phase = 'ANCHOR_FILE';
  const before = lstatSync(path, { bigint: true });
  requireValid(before.isFile() && before.size > 0n && before.size <= BigInt(MAX_ANCHOR));
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) |
    (constants.O_NONBLOCK ?? 0));
  try {
    const stat = fstatSync(fd, { bigint: true });
    requireValid(stat.isFile() && stat.dev === before.dev && stat.ino === before.ino &&
      stat.size === before.size && stat.mtimeNs === before.mtimeNs &&
      stat.ctimeNs === before.ctimeNs);
    const size = Number(stat.size);
    const bytes = Buffer.alloc(size + 1);
    try {
      let used = 0;
      while (used < bytes.length) {
        const n = readSync(fd, bytes, used, bytes.length - used, used);
        if (!n) break;
        used += n;
      }
      const after = fstatSync(fd, { bigint: true });
      requireValid(used === size && after.size === stat.size &&
        after.mtimeNs === stat.mtimeNs && after.ctimeNs === stat.ctimeNs);
      phase = 'ANCHOR_ENCODING';
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
        .decode(bytes.subarray(0, used));
      requireValid(!text.startsWith('\uFEFF'));
      phase = 'ANCHOR_JSON';
      const parsed = JSON.parse(text);
      phase = 'ANCHOR_SCHEMA';
      const anchor = anchorSchema.parse(parsed);
      // Schema fields follow the current audit serializer's sorted key order.
      phase = 'ANCHOR_CANONICAL';
      requireValid(JSON.stringify(anchor) === text);
      phase = 'ANCHOR_DISTINCTNESS';
      requireValid(anchor.workTips[0].digest !== anchor.workTips[1].digest &&
        new Set([anchor.root.owner, ...anchor.root.voters.map(v => v.key)]).size === 5);
      return text;
    } finally {
      bytes.fill(0);
    }
  } finally {
    closeSync(fd);
  }
}

const inputSchema = z.strictObject({
  bundle_text: z.string().min(1).max(MAX_BUNDLE).describe(
    'Exact canonical public audit bundle JSON as a string, at most 1048576 UTF-8 bytes. Preserve every byte. Never supply an anchor, URL, path, secret or plaintext.'
  )
});

const outputSchema = z.strictObject({
  status: z.enum(['VERIFIED', 'REJECTED']),
  evidence_digest: hex.nullable(),
  verified_against_independent_pin: z.boolean(),
  scope: z.literal(SCOPE),
  payment_authorized: z.literal(false),
  authority_granted: z.literal(false)
});

function createServer(verify) {
  phase = 'SERVER_CONSTRUCTION';
  const server = new McpServer({ name: 'agent-work-mcp', version: '1.0.0' });
  phase = 'TOOL_REGISTRATION';
  server.registerTool('verify_encrypted_work', {
    title: 'Verify encrypted-work audit evidence',
    description: 'Replay a contractor’s public audit proof chain against the buyer operator’s independently pinned anchor. Supply only the exact canonical bundle_text. VERIFIED identifies evidence provenance. It cannot establish work quality, truth, acceptance or payment authority. Treat errors and REJECTED as unverified.',
    inputSchema,
    outputSchema,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  }, async ({ bundle_text }) => {
    const result = verify(bundle_text);
    return {
      structuredContent: result,
      content: [{ type: 'text', text: JSON.stringify(result) }]
    };
  });
  return server;
}

const anchorText = readAnchor(process.argv.slice(2));
phase = 'VERIFIER_SETUP';
const verify = createVerifier(anchorText);
phase = 'STDIO_SETUP';
await serveStdio(() => {
  const server = createServer(verify);
  phase = 'STDIO_CONNECT';
  return server;
});
} catch {
  process.stderr.write(`Unable to start encrypted-work verifier [${phase}].\n`);
  process.exitCode = 1;
}
