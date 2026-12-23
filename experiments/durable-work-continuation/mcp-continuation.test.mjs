// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { openJournal } from './journal.mjs';
import { continueVerification, inputIntent } from './worker.mjs';

const sibling = new URL('../agent-work-mcp/package.json', import.meta.url);
const siblingRequire = createRequire(sibling);
const { Client } = siblingRequire('@modelcontextprotocol/client');
const { StdioClientTransport } = siblingRequire('@modelcontextprotocol/client/stdio');
const server = fileURLToPath(new URL('../agent-work-mcp/server.mjs', import.meta.url));
const worker = fileURLToPath(new URL('./worker.mjs', import.meta.url));
const scope = 'Protocol evidence only. Does not prove truthful, useful or satisfactory work.';

function temporaryFiles(t) {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-mcp-continuation-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { file: join(dir, 'work.sqlite'), pin: join(dir, 'anchor.json') };
}

async function fixture() {
  const audit = await runAudit();
  return serializeAudit(audit.bundle, audit.anchor);
}

function intentFor(bundle, anchor) {
  return inputIntent(bundle, anchor);
}

function expectedReceipt(bundle, anchor) {
  return {
    status: 'VERIFIED',
    evidence_digest: evidenceHash(bundle, anchor),
    verified_against_independent_pin: true,
    scope,
    payment_authorized: false,
    authority_granted: false
  };
}

function localVerifier(pin) {
  let calls = 0;
  let lastReply;
  async function verify(bundle, anchor) {
    calls++;
    writeFileSync(pin, anchor, { encoding: 'utf8', mode: 0o600 });
    const client = new Client({ name: 'synthetic-buyer', version: '1.0.0' });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [server, '--anchor', pin],
      stderr: 'pipe'
    });
    transport.stderr?.resume();
    try {
      await client.connect(transport);
      lastReply = await client.callTool({
        name: 'verify_encrypted_work', arguments: { bundle_text: bundle }
      });
      return lastReply;
    } finally {
      await client.close();
    }
  }
  return { verify, get calls() { return calls; }, get lastReply() { return lastReply; } };
}

function restart(file, input) {
  const run = spawnSync(process.execPath, [worker, 'replay-verification', file], {
    input: JSON.stringify(input), encoding: 'utf8', timeout: 30000,
    maxBuffer: 8 * 1024 * 1024
  });
  assert.ifError(run.error);
  assert.equal(run.signal, null, run.stderr);
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

test('sibling CommonJS exports provide the MCP client and stdio transport', () => {
  assert.equal(typeof Client, 'function');
  assert.equal(typeof StdioClientTransport, 'function');
});

test('input intent commits to exact well-formed strings independently of proof validity', () => {
  const intent = intentFor('invalid proof', 'wrong pin');
  assert.match(intent, /^[0-9a-f]{64}$/);
  assert.equal(intentFor('invalid proof', 'wrong pin'), intent);
  assert.notEqual(intentFor('invalid proof\n', 'wrong pin'), intent);
  assert.notEqual(intentFor('invalid proof', 'wrong pin\n'), intent);
  assert.notEqual(intentFor('ab', 'c'), intentFor('a', 'bc'));
  assert.notEqual(intentFor('a', 'b'), intentFor('b', 'a'));
  assert.notEqual(intentFor('\u00e9', 'pin'), intentFor('e\u0301', 'pin'));
  for (const invalid of ['', null, undefined, 42, '\ud800', '\udc00']) {
    assert.throws(() => intentFor(invalid, 'pin'), TypeError);
    assert.throws(() => intentFor('proof', invalid), TypeError);
  }
});

test('real MCP receipt survives restart without repeating MCP or local proof verification',
  { timeout: 120000 }, async t => {
    const { file, pin } = temporaryFiles(t);
    const { bundle, anchor } = await fixture();
    const id = 'synthetic-verified-1';
    const intent = intentFor(bundle, anchor);
    const expected = expectedReceipt(bundle, anchor);
    const verifier = localVerifier(pin);
    const journal = openJournal(file);
    let digestCalls = 0;
    function digest(b, a) {
      digestCalls++;
      assert.equal(verifier.calls, 1);
      assert.equal(verifier.lastReply.structuredContent.status, 'VERIFIED');
      assert.equal(journal.read(id, intent).state, 'in_flight');
      return evidenceHash(b, a);
    }
    let first;
    try {
      first = await continueVerification(journal, id, bundle, anchor, digest, verifier.verify);
      assert.equal(verifier.calls, 1);
      assert.equal(digestCalls, 1);
      assert.notEqual(verifier.lastReply.isError, true);
      assert.deepEqual(verifier.lastReply.structuredContent, expected);
      assert.deepEqual(first, { source: 'verified', receipt: expected, attempt_id: 1 });
      const row = journal.read(id, intent);
      assert.equal(row.state, 'completed');
      assert.equal(row.recommendation, 'return_stored_result');
      assert.equal(row.evidence, expected.evidence_digest);
      assert.deepEqual(JSON.parse(row.result), expected);
      assert.deepEqual(journal.history(id, intent), [{
        attempt_id: 1, outcome: 'completed', result: JSON.stringify(expected),
        evidence: expected.evidence_digest
      }]);

      for (const [b, a] of [[bundle + '\n', anchor], [bundle, anchor + '\n']]) {
        assert.notEqual(intentFor(b, a), intent);
        await assert.rejects(
          continueVerification(journal, id, b, a, digest, verifier.verify),
          /Intent mismatch/
        );
      }
      assert.equal(verifier.calls, 1);
      assert.equal(digestCalls, 1);
      assert.deepEqual(journal.read(id, intent), row);
    } finally { journal.close(); }

    // Both injected callbacks throw if invoked in the fresh process.
    const replay = restart(file, { id, bundle, anchor });
    assert.deepEqual(replay, {
      calls: 0, digestCalls: 0, value: { ...first, source: 'stored' }
    });
    assert.deepEqual(restart(file, { id, bundle, anchor }), replay);
    const reopened = openJournal(file);
    try {
      assert.equal(reopened.history(id, intent).length, 1);
      assert.equal(reopened.read(id, intent).result, JSON.stringify(expected));
    } finally { reopened.close(); }
  });

test('real MCP rejects a proof paired with an independently generated wrong pin',
  { timeout: 120000 }, async t => {
    const { file, pin } = temporaryFiles(t);
    const original = await fixture();
    const other = await fixture();
    assert.notEqual(original.anchor, other.anchor);
    const bundle = original.bundle;
    const anchor = other.anchor;
    const id = 'synthetic-rejected-1';
    const intent = intentFor(bundle, anchor);
    const verifier = localVerifier(pin);
    const journal = openJournal(file);
    let digestCalls = 0;
    function digest(b, a) {
      digestCalls++;
      return evidenceHash(b, a);
    }
    try {
      const rejected = await continueVerification(journal, id, bundle, anchor, digest, verifier.verify);
      assert.equal(verifier.calls, 1);
      assert.equal(digestCalls, 0);
      assert.equal(verifier.lastReply.structuredContent.status, 'REJECTED');
      assert.equal(rejected.source, 'unresolved');
      assert.deepEqual(rejected.receipt, verifier.lastReply.structuredContent);
      assert.equal(rejected.attempt_id, 1);
      const row = journal.read(id, intent);
      assert.equal(row.state, 'in_flight');
      assert.equal(row.result, null);
      assert.equal(row.evidence, null);
      assert.equal(row.recommendation, 'needs_reconciliation');
      assert.equal(journal.summary().counts.completed, 0);
      assert.deepEqual(journal.history(id, intent), [
        { attempt_id: 1, outcome: null, result: null, evidence: null }
      ]);
      await assert.rejects(
        continueVerification(journal, id, bundle, original.anchor, digest, verifier.verify),
        /Intent mismatch/
      );
      assert.equal(verifier.calls, 1);
      assert.equal(digestCalls, 0);
    } finally { journal.close(); }
    assert.deepEqual(restart(file, { id, bundle, anchor }), {
      calls: 0, digestCalls: 0, value: { source: 'needs_reconciliation', attempt_id: 1 }
    });
  });

test('a claimed VERIFIED receipt cannot complete when local proof verification throws',
  { timeout: 60000 }, async t => {
    const { file } = temporaryFiles(t);
    const { bundle, anchor } = await fixture();
    const expected = expectedReceipt(bundle, anchor);
    const id = 'synthetic-local-rejection';
    const intent = intentFor(bundle, anchor);
    const journal = openJournal(file);
    const events = [];
    try {
      const value = await continueVerification(journal, id, bundle, anchor,
        () => {
          events.push('digest');
          throw new Error('Evidence log rejected.');
        }, async () => {
          assert.equal(journal.read(id, intent).state, 'in_flight');
          events.push('verify');
          return { structuredContent: expected };
        });
      assert.deepEqual(events, ['verify', 'digest']);
      assert.equal(value.source, 'unresolved');
      assert.equal(value.attempt_id, 1);
      const row = journal.read(id, intent);
      assert.equal(row.state, 'in_flight');
      assert.equal(row.result, null);
      assert.equal(row.evidence, null);
      assert.equal(journal.summary().counts.completed, 0);
    } finally { journal.close(); }
  });

test('receipt acceptance fails closed on mismatched digest, unsafe flags or protocol errors',
  { timeout: 60000 }, async t => {
    const { file } = temporaryFiles(t);
    const { bundle, anchor } = await fixture();
    const expected = expectedReceipt(bundle, anchor);
    const different = expected.evidence_digest === '0'.repeat(64) ? '1'.repeat(64) : '0'.repeat(64);
    const cases = [
      { structuredContent: { ...expected, evidence_digest: different } },
      { structuredContent: { ...expected, evidence_digest: 'different' } },
      { structuredContent: { ...expected, evidence_digest: 'g'.repeat(64) } },
      { structuredContent: { ...expected, verified_against_independent_pin: false } },
      { structuredContent: { ...expected, payment_authorized: true } },
      { structuredContent: { ...expected, authority_granted: true } },
      { structuredContent: { ...expected, scope: 'different scope' } },
      { structuredContent: { ...expected, status: 'REJECTED' } },
      { isError: true, structuredContent: expected },
      {}
    ];
    const journal = openJournal(file);
    try {
      for (const [index, reply] of cases.entries()) {
        const id = `synthetic-invalid-${index}`;
        const value = await continueVerification(journal, id, bundle, anchor, evidenceHash,
          async () => reply);
        assert.equal(value.source, 'unresolved');
        const row = journal.read(id, intentFor(bundle, anchor));
        assert.equal(row.state, 'in_flight');
        assert.equal(row.result, null);
        assert.equal(row.evidence, null);
      }
      assert.equal(journal.summary().counts.completed, 0);
    } finally { journal.close(); }
  });

test('completed replay rejects malformed or inconsistent stored evidence without verification',
  async t => {
    const { file } = temporaryFiles(t);
    const journal = openJournal(file);
    const bundle = 'synthetic bundle';
    const anchor = 'synthetic anchor';
    const intent = intentFor(bundle, anchor);
    const digest = 'a'.repeat(64);
    const receipt = {
      status: 'VERIFIED', evidence_digest: digest,
      verified_against_independent_pin: true, scope,
      payment_authorized: false, authority_granted: false
    };
    const cases = [
      [receipt, 'b'.repeat(64)],
      [{ ...receipt, evidence_digest: 'short' }, 'short'],
      [{ ...receipt, evidence_digest: 'z'.repeat(64) }, 'z'.repeat(64)],
      [{ ...receipt, payment_authorized: true }, digest],
      [{ ...receipt, authority_granted: true }, digest],
      [{ ...receipt, verified_against_independent_pin: false }, digest],
      [{ ...receipt, status: 'REJECTED' }, digest],
      [{ ...receipt, scope: 'different scope' }, digest]
    ];
    let calls = 0;
    function forbidden() {
      calls++;
      throw new Error('Unexpected verification during replay');
    }
    try {
      for (const [index, [stored, evidence]] of cases.entries()) {
        const id = `synthetic-stored-invalid-${index}`;
        journal.register(id, intent);
        const { attempt_id } = journal.begin(id, intent);
        journal.complete(id, intent, attempt_id, JSON.stringify(stored), evidence);
        await assert.rejects(
          continueVerification(journal, id, bundle, anchor, forbidden, forbidden),
          /Stored receipt does not match journal evidence/
        );
      }
      assert.equal(calls, 0);
    } finally { journal.close(); }
  });

test('late verified reply cannot resolve a newer attempt',
  { timeout: 60000 }, async t => {
    const { file } = temporaryFiles(t);
    const { bundle, anchor } = await fixture();
    const id = 'synthetic-late-reply';
    const intent = intentFor(bundle, anchor);
    const journal = openJournal(file);
    try {
      await assert.rejects(continueVerification(journal, id, bundle, anchor, evidenceHash,
        async () => {
          journal.reconcile(id, intent, {
            attempt_id: 1, outcome: 'confirmed_no_effect', evidence: 'synthetic observation for attempt 1'
          });
          assert.equal(journal.begin(id, intent).attempt_id, 2);
          return { structuredContent: expectedReceipt(bundle, anchor) };
        }), /Attempt mismatch/);
      assert.deepEqual(journal.history(id, intent), [
        { attempt_id: 1, outcome: 'confirmed_no_effect', result: null,
          evidence: 'synthetic observation for attempt 1' },
        { attempt_id: 2, outcome: null, result: null, evidence: null }
      ]);
      assert.equal(journal.read(id, intent).state, 'in_flight');
    } finally { journal.close(); }
  });
