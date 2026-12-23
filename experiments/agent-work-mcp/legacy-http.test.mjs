// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { MAX_BUNDLE, REJECTED, SCOPE } from './verifier.mjs';
import { createPilot, LOCAL_URL, PROTOCOL, TOOL, MAX_REQUEST } from './legacy-http-pilot.mjs';

const MAX_RESPONSE = 128 * 1024;
const initialize = {
  protocolVersion: PROTOCOL,
  capabilities: {},
  clientInfo: { name: 'offline-legacy-probe', version: '0.1.0' }
};
const url = new URL(LOCAL_URL);

function send(pilot, body, { target = LOCAL_URL, method = 'POST', headers = {} } = {}) {
  return pilot.fetch(new Request(target, {
    method,
    headers: {
      host: url.host, origin: url.origin,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream', ...headers
    },
    body, signal: AbortSignal.timeout(30000)
  }));
}

function post(pilot, method, params, id) {
  const headers = method === 'initialize' ? {} : { 'mcp-protocol-version': PROTOCOL };
  return send(pilot, JSON.stringify({ jsonrpc: '2.0', id, method, params }), { headers });
}

async function readBody(response) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0;
  let text = '';
  let complete = false;
  const deadline = AbortSignal.timeout(30000);
  const cancel = () => { void reader.cancel().catch(() => {}); };
  deadline.addEventListener('abort', cancel, { once: true });
  try {
    for (;;) {
      const { done, value } = await reader.read();
      deadline.throwIfAborted();
      if (done) break;
      bytes += value.byteLength;
      assert.ok(bytes <= MAX_RESPONSE, 'Response exceeds byte limit');
      text += decoder.decode(value, { stream: true });
    }
    complete = true;
    return text + decoder.decode();
  } finally {
    deadline.removeEventListener('abort', cancel);
    if (!complete) cancel();
    reader.releaseLock();
  }
}

function decode(text) {
  try { return JSON.parse(text); }
  catch { assert.fail('Malformed response JSON'); }
}

function parseSse(text) {
  const normalized = text.replace(/\r\n?/g, '\n');
  assert.ok(normalized.endsWith('\n\n'), 'Incomplete SSE event');
  const messages = [];
  for (const block of normalized.split(/\n\n+/)) {
    if (!block) continue;
    const data = [];
    let event;
    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue;
      const match = /^(event|data|id|retry): ?(.*)$/.exec(line);
      assert.ok(match, 'Unknown SSE field');
      const [, field, value] = match;
      if (field === 'data') data.push(value);
      if (field === 'event') {
        assert.ok(event === undefined && value === 'message');
        event = value;
      }
      if (field === 'id') assert.ok(!value.includes('\0'));
      if (field === 'retry') assert.ok(/^\d+$/.test(value));
    }
    if (data.length) messages.push(decode(data.join('\n')));
    else assert.ok(block.split('\n').every(line => !line || line.startsWith(':')));
  }
  assert.equal(messages.length, 1);
  return messages[0];
}

function parseRpc(response, text, id) {
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  assert.ok(type === 'application/json' || type === 'text/event-stream');
  const rpc = type === 'application/json' ? decode(text) : parseSse(text);
  assert.ok(rpc && typeof rpc === 'object' && !Array.isArray(rpc));
  assert.ok(rpc.jsonrpc === '2.0' && rpc.id === id);
  assert.notEqual(Object.hasOwn(rpc, 'result'), Object.hasOwn(rpc, 'error'));
  if (Object.hasOwn(rpc, 'error')) {
    assert.ok(Number.isInteger(rpc.error?.code));
    assert.equal(typeof rpc.error.message, 'string');
  } else {
    assert.ok(rpc.result && typeof rpc.result === 'object' && !Array.isArray(rpc.result));
  }
  return rpc;
}

async function request(pilot, method, params, id) {
  const response = await post(pilot, method, params, id);
  const text = await readBody(response);
  assert.equal(response.status, 200);
  return parseRpc(response, text, id);
}

async function connect(pilot) {
  const hello = await request(pilot, 'initialize', initialize, 1);
  assert.equal(hello.result?.protocolVersion, '2025-03-26');
  assert.ok(hello.result.capabilities.tools);
  const ack = await post(pilot, 'notifications/initialized', {});
  assert.ok([200, 202, 204].includes(ack.status));
  assert.ok((await readBody(ack)).trim() === '');
}

function assertVerdict(rpc, expected) {
  assert.ok(!Object.hasOwn(rpc, 'error'));
  const result = rpc.result;
  assert.ok(result.isError === undefined || result.isError === false);
  assert.ok(Object.keys(result).every(k => ['content', 'isError'].includes(k)));
  assert.ok(Array.isArray(result.content) && result.content.length === 1);
  const [item] = result.content;
  assert.ok(item.type === 'text' && typeof item.text === 'string');
  assert.ok(Object.keys(item).length === 2);
  const verdict = decode(item.text);
  assert.ok(isDeepStrictEqual(verdict, expected), 'Unexpected verifier verdict');
  assert.equal(verdict.payment_authorized, false);
  assert.equal(verdict.authority_granted, false);
  assert.equal(verdict.scope, SCOPE);
}

function tamperCertificate(bundle) {
  const document = JSON.parse(bundle);
  const vote = document.episodes[0].certificate.votes[0];
  const signature = vote.signature;
  vote.signature = (signature[0] === '0' ? '1' : '0') + signature.slice(1);
  return JSON.stringify(document);
}

test('offline SDK legacy compatibility', { timeout: 240000 }, async t => {
  assert.equal(PROTOCOL, '2025-03-26');
  const fixture = await runAudit();
  const { bundle, anchor } = serializeAudit(fixture.bundle, fixture.anchor);
  const expected = {
    status: 'VERIFIED', evidence_digest: evidenceHash(bundle, anchor),
    verified_against_independent_pin: true, scope: SCOPE,
    payment_authorized: false, authority_granted: false
  };
  assert.match(expected.evidence_digest, /^[0-9a-f]{64}$/);
  const pilot = createPilot(anchor);
  t.after(() => pilot.close());
  await connect(pilot);

  await t.test('reject baseline cannot negotiate the old version', async () => {
    const baseline = createPilot(anchor, { legacy: 'reject' });
    try {
      const response = await post(baseline, 'initialize', initialize, 1);
      const text = await readBody(response);
      if (response.status === 200) {
        const rpc = parseRpc(response, text, 1);
        assert.ok(rpc.error || (typeof rpc.result.protocolVersion === 'string' &&
          /^\d{4}-\d{2}-\d{2}$/.test(rpc.result.protocolVersion) &&
          rpc.result.protocolVersion !== PROTOCOL));
      } else {
        assert.ok([400, 404, 405, 406, 415, 426].includes(response.status));
      }
    } finally { await baseline.close(); }
  });

  await t.test('reject wrong request boundary', async () => {
    for (const options of [
      { headers: { host: 'localhost' } }, { headers: { origin: 'https://example.invalid' } },
      { target: LOCAL_URL + '/other' }, { target: LOCAL_URL + '?x=1' },
      { method: 'GET' }, { method: 'DELETE' }
    ]) {
      const response = await send(pilot, undefined, options);
      assert.equal(response.status, 403);
      assert.ok((await readBody(response)) === '');
    }
    assert.equal((await send(pilot, '{}', { headers: { 'content-type': 'text/plain' } })).status, 415);
    assert.equal((await send(pilot, ' '.repeat(MAX_REQUEST + 1))).status, 413);
  });

  await t.test('reject malformed JSON, invalid envelopes and wrong versions', async () => {
    for (const body of ['{', 'null', '[]', '{}',
      '{"jsonrpc":"1.0","method":"tools/list","id":1}',
      '{"jsonrpc":"2.0","method":"tools/list","id":null}',
      '{"jsonrpc":"2.0","method":"tools/call"}']) {
      const response = await send(pilot, body);
      assert.equal(response.status, 400);
      const rpc = parseRpc(response, await readBody(response), null);
      assert.equal(rpc.error?.code, body === '{' ? -32700 : -32600);
    }
    const newer = '2025-06-18';
    const init = await post(pilot, 'initialize', { ...initialize, protocolVersion: newer }, 7);
    assert.equal(init.status, 400);
    assert.equal(parseRpc(init, await readBody(init), 7).error?.code, -32602);
    const response = await send(pilot, '{"jsonrpc":"2.0","id":8,"method":"tools/list"}',
      { headers: { 'mcp-protocol-version': newer } });
    assert.equal(response.status, 400);
    assert.equal(parseRpc(response, await readBody(response), 8).error?.code, -32602);
  });

  const listing = await request(pilot, 'tools/list', {}, 2);
  assert.equal(listing.result.tools.length, 1);
  const [tool] = listing.result.tools;
  assert.equal(tool.name, TOOL);
  assert.ok(!Object.hasOwn(tool, 'outputSchema'));
  assert.deepEqual(Object.keys(tool.inputSchema.properties), ['bundle_text']);
  assert.deepEqual(tool.inputSchema.required, ['bundle_text']);
  assert.equal(tool.inputSchema.additionalProperties, false);
  const field = tool.inputSchema.properties.bundle_text;
  assert.equal(field.type, 'string');
  assert.equal(field.minLength, 1);
  assert.equal(field.maxLength, MAX_BUNDLE);

  let id = 10;
  const call = (target, args) => request(target, 'tools/call', {
    name: TOOL, arguments: args
  }, id++);

  await t.test('reject unknown tool and invalid arguments without echo', async () => {
    const valid = { bundle_text: bundle };
    for (const params of [
      { name: 'unknown', arguments: valid }, { name: TOOL },
      { name: TOOL, arguments: valid, anchor },
      ...[{}, { bundle_text: 42 }, { bundle_text: '' },
        { ...valid, anchor }, { ...valid, trustedAnchorText: anchor },
        { bundle_text: 'x'.repeat(MAX_BUNDLE + 1) },
        { bundle_text: 'é'.repeat(Math.floor(MAX_BUNDLE / 2) + 1) }
      ].map(args => ({ name: TOOL, arguments: args }))
    ]) {
      const current = id++;
      const rpc = await request(pilot, 'tools/call', params, current);
      assert.ok(isDeepStrictEqual(rpc, { jsonrpc: '2.0', id: current,
        error: { code: -32602, message: 'Invalid tool parameters' } }));
    }
  });

  assertVerdict(await call(pilot, { bundle_text: bundle }), expected);
  assertVerdict(await call(pilot, { bundle_text: tamperCertificate(bundle) }), REJECTED);
  assertVerdict(await call(pilot, { bundle_text: '{invalid' }), REJECTED);

  const wrongPin = JSON.parse(anchor);
  const tip = wrongPin.generationTip;
  tip.digest = (tip.digest[0] === '0' ? '1' : '0') + tip.digest.slice(1);
  const wrong = createPilot(JSON.stringify(wrongPin));
  t.after(() => wrong.close());
  await connect(wrong);
  assertVerdict(await call(wrong, { bundle_text: bundle }), REJECTED);
});

