// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, unlinkSync, existsSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, isAbsolute } from 'node:path';
import { realpathSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { GROUPS, ASSUMPTIONS, createOwner, extendWorlds, predicates, resolve, createGate, tlsOptions } from './adaptive-crypto.mjs';

const [X, H] = GROUPS;
const choose = (owner, peer = GROUPS, local = GROUPS) => resolve(owner, peer, local);

test('owner worlds, exact selection, intersection and rollback', () => {
  const owner = createOwner('A', [[]]);
  assert.deepEqual(choose(owner).admissible, [X, H]);
  assert.equal(choose(owner).group, X);
  assert.equal(choose(owner, [H]).group, H);
  assert.throws(() => choose(owner, [X], [H]));
  extendWorlds(owner, 1, [[], [X]]);
  assert.deepEqual(choose(owner).admissible, [H]);
  assert.throws(() => choose(owner, [X]), /No admissible/);
  assert.throws(() => extendWorlds(owner, 1, [[], [X]]), /Stale/);
  assert.throws(() => extendWorlds(owner, 2, [[]]), /rollback/);
  assert.throws(() => choose({ epoch: 'A' }), /Untrusted/);
  assert.equal(choose(createOwner('B', [['ML-KEM']])).group, X);
  assert.equal(choose(createOwner('C', [[X], ['ML-KEM']])).group, H);
  assert.throws(() => choose(createOwner('D', [[X, 'ML-KEM']])));
  for (const f of ['CLASSICAL_CERT_AUTH', 'AEAD', 'PLATFORM'])
    assert.throws(() => choose(createOwner('E', [[f]])));
  assert.throws(() => createOwner('F', []));
  assert.throws(() => createOwner('F', [['UNKNOWN']]));
  assert.throws(() => choose(createOwner('F', [[]], [])));
  assert.throws(() => choose(owner, ['unknown']));
});

test('all 32 worlds and all single-world extensions', () => {
  const worlds = Array.from({ length: 32 }, (_, i) => ASSUMPTIONS.filter((_, j) => i & (1 << j)));
  function available(ws) {
    try { return choose(createOwner('exhaustive', ws)).admissible; }
    catch (e) { assert.match(e.message, /No admissible/); return []; }
  }
  for (const w of worlds) {
    const before = available([w]);
    for (const g of GROUPS) {
      const p = predicates(g, w);
      assert.equal(p.authentication, !w.includes('PLATFORM') && !w.includes('CLASSICAL_CERT_AUTH'));
      assert.equal(p.confidentiality, !w.includes('PLATFORM') && !w.includes('AEAD') &&
        (!w.includes(X) || (g === H && !w.includes('ML-KEM'))));
    }
    for (const v of worlds) assert.deepEqual(available([w, v]), before.filter(g => available([v]).includes(g)));
  }
});

function post(gate, ca, group, payload, options = {}) {
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const host = `127.0.0.1:${gate.port}`;
  return new Promise((ok, fail) => {
    const req = https.request({ ...tlsOptions(group), hostname: '127.0.0.1', port: gate.port,
      servername: 'localhost', ca, rejectUnauthorized: true, agent: false,
      path: options.path ?? '/mcp', method: options.method ?? 'POST',
      headers: { host, origin: `https://${host}`, 'content-type': 'application/json',
        accept: 'application/json, text/event-stream', 'content-length': Buffer.byteLength(body),
        ...options.headers }, signal: AbortSignal.timeout(6000) }, res => {
      const socket = res.socket;
      const info = { authorized: socket.authorized, protocol: socket.getProtocol(), reused: socket.isSessionReused() };
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('error', fail);
      res.on('end', () => ok({ ...info, status: res.statusCode, headers: res.headers,
        text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', fail);
    req.end(body);
  });
}
function rpcResponse(response, id) {
  assert.equal(response.status, 200);
  assert.equal(response.authorized, true);
  assert.equal(response.protocol, 'TLSv1.3');
  assert.equal(response.reused, false);
  const frames = response.text.trim().startsWith('{') ? [response.text] :
    response.text.split(/\r?\n/).filter(x => x.startsWith('data:')).map(x => x.slice(5).trim());
  const message = frames.map(x => JSON.parse(x)).find(x => x.id === id);
  assert.ok(message, 'Missing MCP response');
  assert.equal(message.jsonrpc, '2.0');
  assert.equal(message.error, undefined);
  return message.result;
}
function certPair(exe, dir, name) {
  const k = join(dir, `${name}.key`), c = join(dir, `${name}.crt`);
  execFileSync(exe, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout', k, '-out', c], { timeout: 12000, stdio: 'pipe', windowsHide: true });
  return { key: readFileSync(k), cert: readFileSync(c) };
}

test('real hybrid HTTPS and actual MCP verifier', { timeout: 60000 }, async t => {
  const exe = process.env.TEST_OPENSSL;
  if (!exe || !isAbsolute(exe)) return t.skip('Requires trusted absolute TEST_OPENSSL path');
  if (Number(process.versions.node.split('.')[0]) < 24) return t.skip('Requires Node 24 or newer');
  try { for (const g of GROUPS) tls.createSecureContext(tlsOptions(g)); }
  catch (e) { return t.skip(`Runtime lacks required TLS groups: ${e.message}`); }
  const { runAudit, serializeAudit } = await import('../portable-work-audit/relay.mjs');
  const { createVerifier, REJECTED } = await import('./verifier.mjs');
  const fixture = await runAudit();
  const { bundle: bundleText, anchor: anchorText } = serializeAudit(fixture.bundle, fixture.anchor);
  const expected = createVerifier(anchorText)(bundleText);
  assert.equal(expected.status, 'VERIFIED');
  const tampered = JSON.parse(bundleText);
  const vote = tampered.episodes[0].certificate.votes[0];
  vote.signature = (vote.signature[0] === '0' ? '1' : '0') + vote.signature.slice(1);
  const tamperedText = JSON.stringify(tampered);
  const verdict = result => JSON.parse(result.content[0].text);
  const assertValid = result => assert.deepEqual(verdict(result), expected);
  const assertTampered = result => assert.deepEqual(verdict(result), REJECTED);
  const dir = mkdtempSync(join(tmpdir(), 'cf-kya-'));
  let gate;
  try {
    const identity = certPair(exe, dir, 'server');
    const other = certPair(exe, dir, 'other');
    let advisoryVerdict = 'NO_DECLARED_CRITICAL_GAP';
    let advisoryCalls = 0;
    let revokeAt = Infinity;
    const owner = createOwner('local', [[], [X]], GROUPS, () => {
      if (++advisoryCalls === revokeAt) extendWorlds(owner, 1, [[], [X], ['CLASSICAL_CERT_AUTH']]);
      return { verdict: advisoryVerdict, authorized: false, basis: 'caller_declarations_only', findings: [], require_critical_claim: false };
    });
    gate = await createGate({ owner, peer: GROUPS, supported: GROUPS,
      ...identity, trustedAnchorText: anchorText });
    assert.equal(gate.selection.group, H);
    const send = (body, opts) => post(gate, identity.cert, H, body, opts);
    const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: {
      protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'cf-kya-test', version: '1' }
    } };
    await assert.rejects(post(gate, identity.cert, X, init), e => /SSL|TLS|ECONNRESET|EPROTO/.test(e.code ?? '') && /handshake|SSL|TLS/i.test(e.message));
    await assert.rejects(post(gate, other.cert, H, init), e => /CERT|SELF_SIGNED|VERIFY/.test(e.code ?? ''));
    assert.equal(gate.dispatches(), 0);
    for (const [opts, status] of [
      [{ headers: { host: 'foreign.invalid' } }, 403],
      [{ headers: { origin: 'https://foreign.invalid' } }, 403],
      [{ path: '/mcp?x=1' }, 404], [{ path: '/mcp/' }, 404],
      [{ method: 'PUT' }, 405], [{ headers: { 'content-type': 'text/plain' } }, 415]
    ]) assert.equal((await send(init, opts)).status, status);
    try { assert.equal((await send('x'.repeat(1048577))).status, 413); }
    catch (error) { assert.equal(error.code, 'ECONNRESET'); }
    assert.equal(gate.dispatches(), 0);
    assert.equal(gate.dispatches(), 0);
    advisoryVerdict = 'HOLD';
    assert.equal((await send(init)).status, 403);
    assert.equal(gate.dispatches(), 0);
    advisoryVerdict = 'NO_DECLARED_CRITICAL_GAP';
    const first = await send(init);
    assert.equal(rpcResponse(first, 1).protocolVersion, '2025-03-26');
    const headers = { 'mcp-protocol-version': '2025-03-26' };
    if (first.headers['mcp-session-id']) headers['mcp-session-id'] = first.headers['mcp-session-id'];
    const exchange = body => send(body, { headers });
    const ready = await exchange({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.ok([200, 202, 204].includes(ready.status));
    const list = rpcResponse(await exchange({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }), 2);
    assert.ok(list.tools.some(x => x.name === 'verify_encrypted_work'));
    async function verify(id, bundle_text) {
      return rpcResponse(await exchange({ jsonrpc: '2.0', id, method: 'tools/call',
        params: { name: 'verify_encrypted_work', arguments: { bundle_text } } }), id);
    }
    await assertTampered(await verify(3, tamperedText));
    await assertValid(await verify(4, bundleText));
    const count = gate.dispatches();
    revokeAt = advisoryCalls + 2;
    await assert.rejects(exchange({ jsonrpc: '2.0', id: 5, method: 'tools/list', params: {} }));
    assert.equal(gate.dispatches(), count + 1);
    assert.equal(advisoryCalls, revokeAt);
    await assert.rejects(send(init));
    assert.equal(gate.dispatches(), count + 1);
    assert.throws(() => choose(owner), /No admissible/);
  } finally {
    try { if (gate) await gate.close(); }
    finally {
      for (const name of ['server.key', 'server.crt', 'other.key', 'other.crt']) {
        const file = join(dir, name);
        if (existsSync(file)) unlinkSync(file);
      }
      rmdirSync(dir);
    }
  }
});

test('sparse arrays, indexed getters and overridden iteration fail safely', () => {
  const owner = createOwner('dense', [[]]);
  let reads = 0;
  const accessor = [];
  Object.defineProperty(accessor, '0', { get() { reads++; return X; } });
  const outer = [];
  Object.defineProperty(outer, '0', { get() { reads++; return []; } });
  for (const bad of [Array(1), accessor]) {
    assert.throws(() => createOwner('bad', [bad]), /Sparse array or accessor/);
    assert.throws(() => createOwner('bad', [[]], bad), /Sparse array or accessor/);
    assert.throws(() => choose(owner, bad), /Sparse array or accessor/);
    assert.throws(() => choose(owner, GROUPS, bad), /Sparse array or accessor/);
    assert.throws(() => predicates(H, bad), /Sparse array or accessor/);
  }
  assert.throws(() => createOwner('bad', Array(1)), /Sparse array or accessor/);
  assert.throws(() => extendWorlds(owner, 1, outer), /Sparse array or accessor/);
  assert.equal(reads, 0);
  assert.equal(choose(owner).generation, 0);
  const disguised = [X];
  disguised[Symbol.iterator] = function* () { yield H; };
  assert.equal(choose(owner, disguised).group, X);
  assert.throws(() => createOwner('huge', Array(33).fill([])), /length/);
});

test('owner advisory can veto but cannot authorize or change admissibility', () => {
  const good = { verdict: 'NO_DECLARED_CRITICAL_GAP', authorized: false, basis: 'caller_declarations_only', findings: [], require_critical_claim: false };
  const use = value => choose(createOwner('advice', [[X]], GROUPS, () => value));
  assert.equal(use(good).group, H);
  assert.throws(() => choose(createOwner('blocked', [[X, 'ML-KEM']], GROUPS, () => good)), /No admissible/);
  assert.throws(() => createOwner('bad', [[]], GROUPS, null), /callable/);
  for (const value of [null, undefined, true, {}, Promise.resolve(good), { ...good, verdict: 'HOLD' }, { ...good, verdict: 'PASS' }, { ...good, authorized: true }, { ...good, basis: 'verified' }, { ...good, findings: null }, { ...good, confidence: 1 }]) {
    assert.throws(() => use(value), /advisory|HOLD/i);
  }
  let reads = 0;
  const bad = { ...good };
  Object.defineProperty(bad, 'authorized', { get() { reads++; return false; } });
  assert.throws(() => use(bad), /Malformed advisory/);
  assert.equal(reads, 0);
  assert.throws(() => choose(createOwner('throws', [[]], GROUPS, () => { throw new Error('operator unavailable'); })), /operator unavailable/);
  let owner;
  owner = createOwner('reentrant', [[]], GROUPS, () => {
    extendWorlds(owner, 1, [[], [X]]);
    return good;
  });
  assert.throws(() => choose(owner), /Concurrent policy change/);
});

test('real public CF-KYA core supplies synthetic advisory decisions', { timeout: 20000 }, t => {
  const core = process.env.TEST_CFKYA_CORE_PATH;
  const python = process.env.TEST_CFKYA_PYTHON;
  if (!core && !python) return t.skip('Requires independently checked TEST_CFKYA_CORE_PATH and TEST_CFKYA_PYTHON');
  assert.ok(core && python && isAbsolute(core) && isAbsolute(python));
  assert.equal(realpathSync(core), core);
  assert.equal(realpathSync(python), python);
  assert.ok(statSync(core).isFile() && statSync(python).isFile());
  assert.equal(createHash('sha256').update(readFileSync(core)).digest('hex'),
    '36672a5881f77af0dcb90d817a404b307d84b6a8554f05b9ede6598bd64a4e49');
  const program = [
    'import importlib.util, json, sys',
    'spec = importlib.util.spec_from_file_location("cfkya_public_test", sys.argv[1])',
    'module = importlib.util.module_from_spec(spec)',
    'sys.modules[spec.name] = module',
    'spec.loader.exec_module(module)',
    'request = module.EvidenceRequest(**json.load(sys.stdin))',
    'result = module.challenge_decision(request)',
    'print(json.dumps(result, allow_nan=False))'
  ].join('\n');
  const decide = stance => {
    const input = {
      claims: [{ id: 'claim1', assertion: 'The synthetic indicator is green.', critical: true, falsifier: 'The synthetic indicator is red.' }],
      evidence: [{ id: 'evidence1', claim_id: 'claim1', stance, source_ref: 'synthetic:indicator', observed_at: 1767225600 }],
      as_of: 1767225601, max_evidence_age_s: 60
    };
    const env = {};
    if (process.platform === 'win32' && process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    return JSON.parse(execFileSync(python, ['-I', '-B', '-c', program, core], {
      input: JSON.stringify(input), encoding: 'utf8', env, timeout: 7000,
      maxBuffer: 65536, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], shell: false
    }));
  };
  const support = decide('supports');
  const contradiction = decide('contradicts');
  assert.equal(support.verdict, 'NO_DECLARED_CRITICAL_GAP');
  assert.equal(contradiction.verdict, 'HOLD');
  for (const result of [support, contradiction]) {
    assert.equal(result.authorized, false);
    assert.equal(result.basis, 'caller_declarations_only');
    assert.ok(Array.isArray(result.findings));
  }
  assert.equal(choose(createOwner('support', [[X]], GROUPS, () => support)).group, H);
  assert.throws(() => choose(createOwner('contradiction', [[]], GROUPS, () => contradiction)), /Advisory HOLD/);
  assert.throws(() => choose(createOwner('impossible', [[X, 'ML-KEM']], GROUPS, () => support)), /No admissible/);
});
