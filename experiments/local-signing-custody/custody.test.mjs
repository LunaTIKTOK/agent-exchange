// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { witnessPolicy } from '../durable-witnessed-exact-evidence/witness.mjs';
import { committee, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';
import { EMPTY_ROOT, createEvidenceLog, evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { runCustody } from './custody.mjs';

const hash = s => sha256(Buffer.from(s, 'utf8'));
const flip = s => (s[0] === '0' ? '1' : '0') + s.slice(1);
const voters = ['v0', 'v1', 'v2', 'v3'];

function publicOnly(value) {
  if (typeof value === 'string') {
    assert.doesNotMatch(value, /-----BEGIN [^-]*PRIVATE KEY-----|302e020100300506032b657004220420/i);
    return;
  }
  if (value === null || typeof value !== 'object') return;
  assert.ok(Array.isArray(value) || Object.getPrototypeOf(value) === Object.prototype);
  for (const [name, item] of Object.entries(value)) {
    assert.doesNotMatch(name, /^(?:privateKey|private|secret|secretKey|pkcs8|seed|d|jwk|keyObject)$/i);
    publicOnly(item);
  }
}

function replay(log, bundle, anchor) {
  const { index, size, root } = log.append(bundle, anchor);
  return { bundle, anchorId: hash(anchor), index, size, root,
    inclusion: log.inclusion(index, size), consistency: log.consistency(index, size) };
}

test('one real two-episode run with five separate signing processes and durable vote locks', async () => {
  const r = await runCustody();
  publicOnly(r);
  assert.equal(r.processCount, 5);
  const pins = structuredClone(r.pins);
  assert.deepEqual(pins.voters.map(v => v.id), voters);
  const keys = [pins.owner, ...pins.voters.map(v => v.key)];
  assert.equal(new Set(keys).size, 5);
  for (const key of keys) {
    assert.match(key, /^302a300506032b6570032100[0-9a-f]{64}$/);
    const publicKey = createPublicKey({ key: Buffer.from(key, 'hex'), type: 'spki', format: 'der' });
    assert.equal(publicKey.type, 'public');
    assert.equal(publicKey.asymmetricKeyType, 'ed25519');
    assert.equal(publicKey.export({ type: 'spki', format: 'der' }).toString('hex'), key);
  }
  const [[anchorA, anchorB], secondRow] = pins.anchors;
  assert.notEqual(anchorA, anchorB);
  assert.deepEqual(secondRow, [anchorB]);
  const verifier = witnessPolicy(pins);
  assert.equal(r.config, verifier.config);
  const [zero, one, two] = r.checkpoints;
  const [a, b] = r.appends;
  const [first, second] = r.certificates;
  assert.deepEqual(zero, verifier.genesis);
  assert.equal(zero.root, EMPTY_ROOT);
  assert.deepEqual(r.checkpoints.map(p => p.epoch), [0, 1, 2]);
  assert.deepEqual(verifier.verifyHistory([], zero), zero);
  assert.deepEqual(first.votes.map(v => v.id), ['v0', 'v1', 'v2']);
  assert.deepEqual(second.votes.map(v => v.id), ['v0', 'v1', 'v3']);
  assert.deepEqual(verifier.verifyAppend([], zero, a, first), one);
  assert.deepEqual(verifier.verifyHistory([first], one), one);
  assert.deepEqual(verifier.verifyAppend([first], one, b, second), two);
  assert.deepEqual(verifier.verifyHistory([first, second], two), two);

  // Reconstruct the existing committee independently from the fixture trust inputs.
  const domain = 'astra/durable-witnessed-exact-evidence/v1';
  const schedule = pins.anchors.map(row => row.map(hash).sort());
  const seed = hash(JSON.stringify([domain, 'policy', schedule]));
  const genesis = hash(JSON.stringify([domain, 'genesis', seed, EMPTY_ROOT]));
  const c = committee({ deployment: 'astra-exact-witness-v1', workId: 'exact-evidence-append-v1',
    owner: pins.owner, voters: pins.voters, seed, genesis });
  assert.equal(c.config, verifier.config);
  assert.equal(genesis, zero.digest);
  assert.equal(c.verifyCertificate(first), one.digest);
  assert.equal(c.verifyCertificate(second), two.digest);
  assert.equal(c.digest(first.authorization.proposal), one.digest);
  assert.equal(c.digest(second.authorization.proposal), two.digest);
  assert.equal(first.authorization.proposal.previous, zero.digest);
  assert.equal(second.authorization.proposal.previous, one.digest);

  const leafA = evidenceHash(a.bundle, anchorA);
  const leafB = evidenceHash(b.bundle, anchorB);
  assert.notEqual(leafA, leafB);
  assert.equal(first.authorization.proposal.evidence, leafA);
  assert.equal(second.authorization.proposal.evidence, leafB);
  assert.equal(a.root, leafA);
  assert.equal(b.root, sha256(Buffer.concat([Buffer.of(1), Buffer.from(leafA, 'hex'), Buffer.from(leafB, 'hex')])));
  assert.equal(a.inclusion, '[]');
  assert.equal(a.consistency, '[]');
  assert.equal(b.inclusion, JSON.stringify([leafA]));
  assert.equal(b.consistency, JSON.stringify([leafB]));
  for (let pass = 0; pass < 2; pass++) {
    const log = createEvidenceLog();
    assert.deepEqual(replay(log, a.bundle, anchorA), a);
    assert.deepEqual(replay(log, b.bundle, anchorB), b);
    assert.equal(log.head().root, two.root);
    assert.deepEqual(replay(createEvidenceLog(), b.bundle, anchorB), r.competing);
  }
  const other = r.competingAuthorization;
  assert.equal(other.proposal.previous, zero.digest);
  assert.equal(other.proposal.epoch, 1);
  assert.equal(other.proposal.config, verifier.config);
  assert.equal(other.proposal.evidence, leafB);
  assert.equal(other.proposal.ciphertext, leafB);
  assert.notEqual(other.ownerSignature, first.authorization.ownerSignature);
  assert.deepEqual(r.firstVote, first.votes[0]);
  assert.deepEqual(r.retry, r.firstVote);
  assert.deepEqual(r.checks, {
    identity: Array(5).fill('identity'), initialized: Array(5).fill('initialized'),
    stale: Array(4).fill('stale'), reopened: ['v0', ...voters],
    ownerAnchor: 'anchor', anchor: 'anchor', substitution: 'evidence', proof: 'evidence',
    pin: 'pin', signature: 'owner-signature', role: 'role', conflict: 'conflict',
    voterRole: 'role', ownerProof: 'evidence', position: 'position', binding: 'binding',
    ownerCertificate: 'invalid-vote', ownerRollback: 'state', invalidHistory: 'invalid-vote',
    consistency: 'evidence', predecessor: 'predecessor', positionAnchor: 'anchor', staleVote: 'stale'
  });
  assert.deepEqual(r.observations, [one, two].map(pin => voters.map(role => ({ role, pin }))));
  assert.equal(r.observations[1][2].role, 'v2');
  assert.ok(!second.votes.some(v => v.id === 'v2'));

  const damaged = structuredClone(second);
  damaged.votes[0].signature = flip(damaged.votes[0].signature);
  assert.throws(() => verifier.verifyAppend([first], one, b, damaged), /invalid vote/);
  const forged = structuredClone(first);
  forged.authorization.ownerSignature = flip(forged.authorization.ownerSignature);
  assert.throws(() => verifier.verifyAppend([], zero, a, forged), /invalid owner signature/);
  assert.throws(() => verifier.verifyAppend([], zero, r.competing, first), /root or leaf/);
  assert.throws(() => verifier.verifyAppend([first], one, { ...b, consistency: '[]' }, second), /Evidence log rejected/);
  assert.throws(() => verifier.verifyAppend([first], one, { ...b, inclusion: '[]' }, second), /Evidence log rejected/);
  assert.throws(() => verifier.verifyAppend([], zero, { ...a, bundle: a.bundle + ' ' }, first), /Evidence log rejected|invalid bundle/);
  assert.throws(() => verifier.verifyHistory([first, second], one), { message: 'stale or mismatched checkpoint' });
  const duplicate = structuredClone(first);
  duplicate.votes[2] = structuredClone(duplicate.votes[0]);
  assert.throws(() => verifier.verifyAppend([], zero, a, duplicate), { message: 'unknown or duplicate voter' });
  const extra = { ...a, privateKey: 'synthetic-invalid-field' };
  assert.throws(() => verifier.verifyAppend([], zero, extra, first), { message: 'invalid witness object' });
  assert.throws(() => verifier.verifyAppend([], zero, { ...a, index: -0 }, first), { message: 'invalid witness integer' });
  assert.throws(() => verifier.verifyHistory([first, second], { ...two, root: flip(two.root) }), /root/);
  const changed = witnessPolicy({ ...pins, anchors: [[anchorB], [anchorB]] });
  assert.notEqual(changed.config, r.config);
  assert.throws(() => changed.verifyAppend([], changed.genesis, a, first), /untrusted anchor/);
});

async function malformed(input) {
  const env = {};
  for (const k of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  const file = fileURLToPath(new URL('./custody.mjs', import.meta.url));
  const cp = spawn(process.execPath, [file, '--custodian', 'owner'], {
    shell: false, windowsHide: true, env, stdio: ['pipe', 'pipe', 'ignore']
  });
  let output = 0;
  cp.stdout.on('data', chunk => { output += chunk.length; });
  cp.stdin.on('error', () => {});
  const outcome = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cp.kill(); reject(new Error('child timeout')); }, 30000);
    cp.once('error', err => { clearTimeout(timer); reject(err); });
    cp.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    cp.stdin.end(input);
  });
  assert.deepEqual(outcome, { code: 1, signal: null });
  assert.equal(output, 0);
}

test('fresh children fail closed on malformed frames without protocol replies', async () => {
  const good = '{"request":{"op":"register"},"seq":1}';
  const cases = [
    '{"request":{"op":"register"},"seq":1,"seq":1}\n',
    '{"seq":1,"request":{"op":"register"}}\n',
    good + '\r\n',
    '\uFEFF' + good + '\n',
    good,
    '\n',
    good.replace(':1}', ':1.0}') + '\n',
    good.replace(':1}', ':2}') + '\n',
    '{"request":{"extra":true,"op":"register"},"seq":1}\n',
    '{"request":{"op":"unknown"},"seq":1}\n',
    '{"request":{"op":"vote"},"seq":1}\n',
    '{"request":{"op":"register"},"seq":1,"x":"\\ud800"}\n',
    Buffer.concat([Buffer.from('{"request":{"op":"'), Buffer.of(0xc0, 0xaf), Buffer.from('"},"seq":1}\n')]),
    '['.repeat(22) + '0' + ']'.repeat(22) + '\n',
    Buffer.alloc(12 * 1024 * 1024, 0x61)
  ];
  for (const input of cases) await malformed(input);
});

test('a registered child cannot report clean shutdown without init and stop', async () => {
  const file = fileURLToPath(new URL('./custody.mjs', import.meta.url));
  const env = {};
  for (const k of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  const cp = spawn(process.execPath, [file, '--custodian', 'owner'], {
    shell: false, windowsHide: true, env, stdio: ['pipe', 'pipe', 'ignore']
  });
  const chunks = [];
  cp.stdout.on('data', b => chunks.push(b));
  cp.stdin.on('error', () => {});
  const outcome = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cp.kill('SIGKILL'); reject(new Error('child timeout')); }, 30000);
    cp.once('error', e => { clearTimeout(timer); reject(e); });
    cp.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    cp.stdin.write('{"request":{"op":"register"},"seq":1}\n');
    let received = '';
    cp.stdout.on('data', chunk => {
      received += chunk.toString('utf8');
      if (received.includes('\n') && !cp.stdin.writableEnded) cp.stdin.end();
    });
  });
  assert.deepEqual(outcome, { code: 1, signal: null });
  const wire = Buffer.concat(chunks).toString('utf8');
  assert.match(wire, /^\{"result":\{"key":"302a300506032b6570032100[0-9a-f]{64}","role":"owner"\},"seq":1\}\n$/);
  publicOnly(JSON.parse(wire));
});
