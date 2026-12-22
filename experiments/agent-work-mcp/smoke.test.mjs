// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { createVerifier, MAX_BUNDLE, REJECTED, SCOPE } from './verifier.mjs';

const server = fileURLToPath(new URL('./server.mjs', import.meta.url));
const name = 'verify_encrypted_work';

const startupCodes = new Set([
  'SDK_SERVER_IMPORT', 'SDK_STDIO_IMPORT', 'ZOD_IMPORT', 'VERIFIER_IMPORT',
  'SCHEMA_SETUP', 'ANCHOR_ARGUMENTS', 'ANCHOR_FILE', 'ANCHOR_ENCODING',
  'ANCHOR_JSON', 'ANCHOR_SCHEMA', 'ANCHOR_CANONICAL', 'ANCHOR_DISTINCTNESS',
  'VERIFIER_SETUP', 'SERVER_CONSTRUCTION', 'TOOL_REGISTRATION',
  'STDIO_SETUP', 'STDIO_CONNECT'
]);

function startupCode(stderr) {
  const fallback = 'NO_SAFE_DIAGNOSTIC';
  if (typeof stderr !== 'string' || Buffer.byteLength(stderr) > 16384) return fallback;
  let code;
  for (const line of stderr.split(/\r?\n/)) {
    const match = /^Unable to start encrypted-work verifier \[([A-Z_]+)\]\.$/.exec(line);
    if (!match) continue;
    if (code !== undefined || !startupCodes.has(match[1])) return fallback;
    code = match[1];
  }
  return code ?? fallback;
}

function startupMustFail(args, expectedCode) {
  const run = spawnSync(process.execPath, [server, ...args], {
    encoding: 'utf8', timeout: 15000, maxBuffer: 16384, windowsHide: true
  });
  assert.ok(!run.error, 'Startup probe failed to execute or exceeded its limits');
  const code = startupCode(run.stderr);
  assert.equal(run.status, 1, `Unexpected startup exit [${code}]`);
  assert.ok(run.stdout === '', 'Startup failure wrote protocol output');
  assert.equal(code, expectedCode, 'Unexpected startup failure phase');
}

async function withBuyer(path, action) {
  const client = new Client({ name: 'synthetic-buyer', version: '1.0.0' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [server, '--anchor', path],
    stderr: 'pipe'
  });
  const stderr = transport.stderr;
  assert.ok(stderr && typeof stderr.on === 'function', 'SDK stderr pipe unavailable');
  const limit = 512;
  const captured = Buffer.alloc(limit);
  let used = 0;
  let overflow = false;
  const collect = chunk => {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const count = Math.min(bytes.length, limit - used);
    bytes.copy(captured, used, 0, count);
    used += count;
    if (count < bytes.length) overflow = true;
  };
  stderr.on('data', collect);
  let connected = false;
  let failed = false;
  let failure;
  try {
    await client.connect(transport);
    connected = true;
    await action(client);
  } catch (error) {
    failed = true;
    failure = error;
  } finally {
    try {
      await client.close();
    } catch (error) {
      if (!failed) {
        failed = true;
        failure = error;
      }
    } finally {
      stderr.off('data', collect);
    }
  }
  const code = overflow ? 'STDERR_LIMIT' : startupCode(captured.toString('utf8', 0, used));
  captured.fill(0);
  if (failed && !connected) {
    const rpcCode = Number.isSafeInteger(failure?.code) ? failure.code : 'UNKNOWN';
    assert.fail(`MCP initialization failed [${code}] RPC ${rpcCode}`);
  }
  if (failed) throw failure;
}

function checkResult(reply, expected) {
  assert.ok(!reply.isError);
  assert.deepEqual(reply.structuredContent, expected);
  assert.equal(reply.content.length, 1);
  assert.equal(reply.content[0].type, 'text');
  assert.equal(reply.content[0].text, JSON.stringify(expected));
  assert.equal(reply.structuredContent.payment_authorized, false);
  assert.equal(reply.structuredContent.authority_granted, false);
}

async function invalidArguments(client, args) {
  let reply;
  try {
    reply = await client.callTool({ name, arguments: args });
  } catch (error) {
    // Some protocol versions surface invalid parameters as JSON-RPC errors.
    assert.equal(error.code, -32602);
    return;
  }
  assert.equal(reply.isError, true);
  assert.equal(reply.structuredContent, undefined);
}

test('buyer discovers and verifies a real audit over local MCP stdio',
  { timeout: 240000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), 'agent-work-mcp-'));
    const path = join(dir, 'trusted-anchor.json');
    try {
      // Exercise dependency loading before generating the expensive fixture.
      startupMustFail([], 'ANCHOR_ARGUMENTS');
      const fixture = await runAudit();
      const { bundle, anchor } = serializeAudit(fixture.bundle, fixture.anchor);
      assert.ok(Buffer.byteLength(anchor) <= 16 * 1024, 'Relay anchor exceeds startup byte limit');
      assert.ok(Buffer.byteLength(bundle) <= MAX_BUNDLE, 'Relay bundle exceeds tool byte limit');
      const { root } = JSON.parse(anchor);
      const rootKeys = [root.owner, ...root.voters.map(v => v.key)];
      const rootKeyPattern = /^302a300506032b6570032100[0-9a-f]{64}$/;
      assert.ok(rootKeys.every(key => typeof key === 'string' && rootKeyPattern.test(key)),
        'Relay checkpoint root keys must be 44-byte Ed25519 DER SPKI in lowercase hex');
      await writeFile(path, anchor, { flag: 'wx', mode: 0o600 });
      const expected = {
        status: 'VERIFIED',
        evidence_digest: evidenceHash(bundle, anchor),
        verified_against_independent_pin: true,
        scope: SCOPE,
        payment_authorized: false,
        authority_granted: false
      };
      assert.match(expected.evidence_digest, /^[0-9a-f]{64}$/);

      const damaged = JSON.parse(bundle);
      const vote = damaged.episodes[0].certificate.votes[0];
      vote.signature = (vote.signature[0] === '0' ? '1' : '0') + vote.signature.slice(1);
      const tampered = JSON.stringify(damaged);
      const wrong = JSON.parse(anchor);
      const tip = wrong.generationTip;
      tip.digest = (tip.digest[0] === '0' ? '1' : '0') + tip.digest.slice(1);
      const wrongAnchor = JSON.stringify(wrong);

      await withBuyer(path, async client => {
        const { tools } = await client.listTools();
        assert.deepEqual(tools.map(t => t.name), [name]);
        assert.deepEqual(Object.keys(tools[0].inputSchema.properties), ['bundle_text']);
        assert.equal(tools[0].inputSchema.additionalProperties, false);
        assert.ok(tools[0].outputSchema);
        const call = bundle_text => client.callTool({ name, arguments: { bundle_text } });
        checkResult(await call(bundle), expected);
        for (const text of ['{}', '{', bundle + '\n', tampered, 'https://invalid.example/', path]) {
          checkResult(await call(text), REJECTED);
        }
        await invalidArguments(client, { bundle_text: bundle, anchor_text: wrongAnchor });
        await invalidArguments(client, { bundle_text: bundle, anchor_path: path });
        await invalidArguments(client, { bundle_text: 123 });
        await invalidArguments(client, { bundle_text: 'x'.repeat(MAX_BUNDLE + 1) });
        checkResult(await call('é'.repeat(MAX_BUNDLE / 2 + 1)), REJECTED);

        // Replacing the file cannot change an already-running verifier's pin.
        await writeFile(path, wrongAnchor);
        checkResult(await call(bundle), expected);
      });

      await withBuyer(path, async client => {
        await client.listTools();
        const reply = await client.callTool({ name, arguments: { bundle_text: bundle } });
        checkResult(reply, REJECTED);
      });

      const verify = createVerifier(anchor);
      assert.deepEqual(verify('\ud800'), REJECTED);
      assert.deepEqual(verify(bundle, wrongAnchor), REJECTED);
      assert.deepEqual(verify(''), REJECTED);
      startupMustFail(['--anchor', 'relative.json'], 'ANCHOR_ARGUMENTS');
      startupMustFail(['--anchor', 'https://invalid.example/anchor'], 'ANCHOR_ARGUMENTS');
      startupMustFail(['--anchor', dir], 'ANCHOR_FILE');
      startupMustFail(['--anchor', path, '--anchor', path], 'ANCHOR_ARGUMENTS');
      for (const [invalid, code] of [
        ['', 'ANCHOR_FILE'],
        ['{', 'ANCHOR_JSON'],
        ['{}', 'ANCHOR_SCHEMA'],
        [anchor + '\n', 'ANCHOR_CANONICAL'],
        ['\uFEFF' + anchor, 'ANCHOR_ENCODING'],
        [Buffer.from([0xc3, 0x28]), 'ANCHOR_ENCODING'],
        [Buffer.alloc(16385), 'ANCHOR_FILE']
      ]) {
        await writeFile(path, invalid);
        startupMustFail(['--anchor', path], code);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
