// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDidWbaDocument, DidProfile, generateRfc9421OriginProof, VM_KEY_AUTH } from '@awiki/anp-typescript-sdk';
import { EXEC, RULE, authenticated, encode, hash, parse, signed, tuple, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { openKernel } from '../cognitive-extension-pilot/kernel.mjs';
import { createVerifier } from '../agent-work-mcp/verifier.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { receive } from './atomic-receiver.mjs';
import { DOMAIN, observationArtifact, openBoundKernel } from './bound-worker.mjs';

const audit = await runAudit();
const { bundle, anchor } = await serializeAudit(audit.bundle, audit.anchor);
const proof = await createVerifier(anchor)(bundle);
assert.equal(proof.status, 'VERIFIED');
const workerKey = generateKeyPairSync('ed25519');
const buyerKey = generateKeyPairSync('ed25519');
const otherKey = generateKeyPairSync('ed25519');
const pub = pair => pair.publicKey.export({ type: 'spki', format: 'pem' });
const priv = pair => pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
const now = Math.floor(Date.now() / 1000);
const { didDocument: doc, keys } = await createDidWbaDocument('sender.example', {
  didProfile: DidProfile.E1, pathSegments: ['sender'], enableE2ee: false
});
const auth = doc.authentication[0];
const keyId = typeof auth === 'string' ? auth : auth.id;
const originKey = keys[keyId.slice(doc.id.length + 1)] ?? keys[VM_KEY_AUTH];
assert.ok(originKey?.privateKeyPem);

function goal(id = 'sample', version = 1) {
  return { id, version, description: 'Observe synthetic latency', expectedDigest: proof.evidence_digest,
    criterion: { metric: 'latency', unit: 'ms', min: 40, max: 45 } };
}

function result({ taskId, goalId, version, specDigest, criterion: { metric, unit } }, value = 42) {
  return { taskId, goalId, version, specDigest, metric, unit, value };
}

function denied(x) {
  assert.equal(x.authority_granted, false);
  assert.equal(x.payment_authorized, false);
}

function attachment(attachment_id, mime_type, bytes, object_uri) {
  return { attachment_id, mime_type, size: String(bytes.length),
    digest: { alg: 'sha-256', value_b64u: hash(bytes) },
    access_info: { object_uri }, encryption_info: { mode: 'none' } };
}

function edit(bytes, change) {
  const x = parse(bytes);
  change(x);
  return wire(x);
}

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bound-worker-'));
  const handles = new Set();
  const policies = new Map();
  let time = now;
  const file = name => join(dir, name + '.sqlite');
  function open(name = 'kernel', options = {}) {
    const k = openBoundKernel({ path: file(name), trustedAnchorText: anchor,
      lookupPolicy: task => policies.get(task), clock: () => time, ...options });
    handles.add(k);
    return k;
  }
  function close(k) { k.close(); handles.delete(k); }
  t.after(() => {
    for (const k of handles) k.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { file, open, close, policies, setTime: x => { time = x; } };
}

// The independent synthetic reference is 42. Overrides exercise other receivers.
async function issue(w, task, label, options = {}) {
  const criterion = options.criterion ?? observationArtifact(result(task, 42), bundle);
  const artifact = options.artifact ?? Buffer.from(criterion);
  const operation = 'operation-' + label;
  const nonce = 'synthetic-nonce-' + label;
  const local = attachment('artifact', 'text/plain', artifact, 'https://fixtures.invalid/artifact');
  const expectedExecution = [EXEC, 'worker-1', task.taskId, 1, 'mandate-1', operation,
    RULE, hash(criterion), 'message-1', local];
  const origin = { didDocument: doc, senderDid: doc.id, recipientDid: 'did:wba:buyer.example',
    messageId: 'message-1', operationId: operation, artifactId: 'artifact', envelopeId: 'execution',
    artifactUri: 'https://objects.example/work/artifact.txt',
    envelopeUri: 'https://objects.example/work/execution.json', workerPem: pub(workerKey), expectedExecution };
  const policy = wire([origin, 'buyer-1', pub(buyerKey), encode(criterion), now - 30, now + 100, false]);
  const envelope = wire(signed(expectedExecution, workerKey.privateKey));
  const method = 'direct.send';
  const meta = { profile: 'anp.direct.base.v1', security_profile: 'transport-protected',
    sender_did: doc.id, target: { kind: 'agent', did: origin.recipientDid },
    operation_id: operation, message_id: origin.messageId, created_at: new Date(now * 1000).toISOString(),
    content_type: 'application/anp-attachment-manifest+json' };
  const body = { payload: { attachments: [
    attachment('artifact', 'text/plain', artifact, origin.artifactUri),
    attachment('execution', 'application/json', envelope, origin.envelopeUri)
  ] } };
  const origin_proof = await generateRfc9421OriginProof(method, meta, body, originKey.privateKeyPem,
    keyId, { created: now - 10, expires: now + 60, nonce });
  const packet = wire({ method, meta, body, origin_proof });
  const receipt = await receive(w.file('buyer-' + label), policy, priv(buyerKey), packet, artifact, envelope, now);
  return { policy, input: { packet, artifact, envelope, receipt, bundle } };
}

function enroll(w, task, fixture) {
  w.policies.set(task.taskId, fixture.policy);
  return fixture.input;
}

function resign(input, change, key = buyerKey) {
  const [s] = parse(input.receipt);
  change(s);
  return { ...input, receipt: wire(signed(s, key.privateKey)) };
}

test('baseline accepts plausible 41 with the same real audit', async () => {
  denied(proof);
  const k = openKernel({ path: ':memory:', trustedAnchorText: anchor, accept: () => true });
  try {
    k.owner.setGoal(goal());
    const r = await k.worker.submit(result(k.worker.propose()[0], 41), bundle);
    assert.equal(r.accepted, true);
    assert.equal(r.result.value, 41);
    denied(r);
  } finally { k.close(); }
});

test('exact buyer acceptance, mutation snapshot, replay, restart and expiry', async t => {
  const w = workspace(t);
  const k = w.open();
  k.owner.setGoal(goal());
  const [task] = k.worker.propose();
  denied(task);
  assert.deepEqual(Object.keys(k.worker).sort(), ['propose', 'submit']);
  assert.ok(Object.isFrozen(k.worker));
  const f = await issue(w, task, 'good');
  const input = enroll(w, task, f);
  assert.deepEqual(parse(input.artifact), [DOMAIN, result(task), hash(Buffer.from(bundle, 'utf8'))]);
  const mutable = { ...input };
  for (const key of ['packet', 'artifact', 'envelope', 'receipt']) mutable[key] = Buffer.from(input[key]);
  const pending = k.worker.submit(mutable);
  for (const key of ['packet', 'artifact', 'envelope', 'receipt']) mutable[key].fill(0);
  mutable.bundle = 'changed';
  const saved = await pending;
  assert.equal(saved.accepted, true);
  assert.equal(saved.proof, 'VERIFIED');
  assert.equal(saved.evidence_digest, proof.evidence_digest);
  assert.deepEqual(saved.result, result(task));
  assert.equal(saved.buyer_receipt_verified, true);
  assert.equal(saved.kernel_decision, 'evaluated');
  denied(saved);
  const replay = { ...saved, kernel_decision: 'historical-match' };
  assert.deepEqual(await k.worker.submit(input), replay);
  w.close(k);
  const reopened = w.open();
  assert.deepEqual(reopened.worker.propose(), []);
  assert.deepEqual(await reopened.worker.submit(input), replay);
  w.setTime(now + 100);
  await assert.rejects(reopened.worker.submit(input), /inactive mandate/);
  assert.deepEqual(reopened.owner.history('sample')[0].outcome,
    { ...saved, buyer_receipt_verified: false, kernel_decision: 'kernel-history-only' });
});

test('legacy decisions never acquire historical buyer provenance', async t => {
  for (const value of [41, 42]) {
    const w = workspace(t);
    const name = 'legacy-' + value;
    const raw = openKernel({ path: w.file(name), trustedAnchorText: anchor, accept: () => true });
    let task;
    try {
      raw.owner.setGoal(goal());
      [task] = raw.worker.propose();
      assert.equal((await raw.worker.submit(result(task, value), bundle)).accepted, true);
    } finally { raw.close(); }
    const k = w.open(name);
    const prior = k.owner.history('sample')[0].outcome;
    assert.equal(prior.accepted, true);
    assert.equal(prior.buyer_receipt_verified, false);
    assert.equal(prior.kernel_decision, 'kernel-history-only');
    denied(prior);
    assert.deepEqual(k.worker.propose(), []);
    const f = await issue(w, task, name);
    await assert.rejects(k.worker.submit(f.input), /invalid byte input/);
    const input = enroll(w, task, f);
    await assert.rejects(k.worker.submit(resign(input, () => {}, otherKey)), /invalid signature/);
    if (value === 41) {
      await assert.rejects(k.worker.submit(input), /conflicting result/);
    } else {
      const match = await k.worker.submit(input);
      assert.equal(match.kernel_decision, 'historical-match');
      assert.equal(match.buyer_receipt_verified, true);
      assert.equal(match.accepted, true);
      denied(match);
    }
    assert.deepEqual(k.owner.history('sample')[0].outcome, prior);
  }
});

test('policy changes during kernel verification block fresh and historical returns', async t => {
  const w = workspace(t);
  let reads = 0;
  let armed = false;
  // Test-only scheduling probe. The third read immediately precedes kernel.submit.
  const k = w.open('kernel', { lookupPolicy(task) {
    const bytes = w.policies.get(task);
    if (armed && ++reads === 3) queueMicrotask(() => w.policies.delete(task));
    return bytes;
  } });
  k.owner.setGoal(goal());
  const [task] = k.worker.propose();
  const f = await issue(w, task, 'late');
  const input = enroll(w, task, f);
  armed = true;
  await assert.rejects(k.worker.submit(input), /invalid byte input/);
  assert.equal(reads, 4);
  assert.equal(k.owner.history('sample')[0].outcome, null);
  armed = false;
  enroll(w, task, f);
  assert.equal((await k.worker.submit(input)).kernel_decision, 'evaluated');
  const prior = k.owner.history('sample')[0].outcome;
  reads = 0;
  armed = true;
  await assert.rejects(k.worker.submit(input), /invalid byte input/);
  assert.equal(reads, 4);
  assert.deepEqual(k.owner.history('sample')[0].outcome, prior);
});

test('wrong bytes, wrong trust, unrelated and rejected receipts leave the task open', async t => {
  const w = workspace(t);
  const k = w.open();
  k.owner.setGoal(goal());
  k.owner.setGoal(goal('unrelated'));
  const [task, other] = k.worker.propose();
  const good = await issue(w, task, 'checks');
  const input = good.input;
  const wrong = observationArtifact(result(task, 41), bundle);
  const unrelated = await issue(w, other, 'other');
  const rejected = await issue(w, task, 'reject', { artifact: wrong });
  const rejectedStatement = authenticated(parse(rejected.input.receipt), pub(buyerKey), x => tuple(x, 16));
  assert.equal(rejectedStatement[14], 'rejected');
  await assert.rejects(k.worker.submit(input), /invalid byte input/);
  enroll(w, task, rejected);
  await assert.rejects(k.worker.submit(rejected.input), /buyer did not accept/);
  await assert.rejects(k.worker.submit(resign(rejected.input, s => { s[14] = 'accepted'; })), /criterion bytes mismatch/);
  enroll(w, task, good);
  const differentlyApproved = await issue(w, task, 'wrong', { criterion: wrong });
  for (const bad of [
    { ...input, artifact: wrong },
    { ...input, bundle: bundle + ' ' },
    { ...input, bundle: bundle + '\ud800' },
    { ...input, artifact: Buffer.concat([input.artifact, Buffer.from(' ')]) },
    { ...input, artifact: edit(input.artifact, a => { a[1].version++; }) },
    { ...input, artifact: edit(input.artifact, a => { a[1].goalId = 'unrelated'; }) },
    { ...input, artifact: edit(input.artifact, a => { a[1] = { value: 42, ...a[1] }; }) },
    { ...input, measurement: result(task, 41) },
    { ...input, policy: differentlyApproved.policy },
    { ...input, receipt: unrelated.input.receipt },
    { ...input, receipt: edit(input.receipt, r => { r[0][14] = 'rejected'; }) },
    { ...input, packet: edit(input.packet, p => { p.meta.created_at = new Date((now - 1) * 1000).toISOString(); }) },
    { ...input, envelope: wire([]) },
    differentlyApproved.input,
    resign(input, () => {}, otherKey)
  ]) await assert.rejects(k.worker.submit(bad));
  for (const change of [
    p => { p[2] = pub(otherKey); }, p => { p[2] = pub(workerKey); },
    p => { p[0].expectedExecution[2] = other.taskId; }, p => { p[6] = true; },
    p => { p[5]++; }, p => { p[0].workerPem = pub(otherKey); }
  ]) {
    w.policies.set(task.taskId, edit(good.policy, change));
    await assert.rejects(k.worker.submit(input));
  }
  enroll(w, task, good);
  assert.equal(k.owner.history(task.goalId)[0].outcome, null);
  assert.equal((await k.worker.submit(input)).result.value, 42);
});

test('authenticated receipt must match every pin, SDK metadata and time interval', async t => {
  const w = workspace(t);
  const k = w.open();
  k.owner.setGoal(goal());
  const [task] = k.worker.propose();
  const input = enroll(w, task, await issue(w, task, 'fields'));
  for (let i = 0; i < 15; i++) {
    const bad = resign(input, s => {
      s[i] = i === 14 ? 'rejected' : typeof s[i] === 'number' ? s[i] + 1 :
        i >= 6 && i <= 9 ? hash(Buffer.from('substitute')) : s[i] + '-changed';
    });
    await assert.rejects(k.worker.submit(bad), /receipt binding mismatch|buyer did not accept/, `field ${i}`);
  }
  await assert.rejects(k.worker.submit(resign(input, s => { s.push('extra'); })), /tuple/);
  await assert.rejects(k.worker.submit(resign(input, s => { s[15] = now + 1; })), /future receipt/);
  await assert.rejects(k.worker.submit(resign(input, s => { s[15] = now - 31; })), /inactive mandate/);
  await assert.rejects(k.worker.submit(resign(input, s => { s[15] = now - 11; })), /outside signed interval/);
  w.setTime(now + 61);
  await assert.rejects(k.worker.submit(resign(input, s => { s[15] = now + 60; })), /outside signed interval/);
  w.setTime(now + 0.5);
  await assert.rejects(k.worker.submit(input));
  assert.equal(k.owner.history('sample')[0].outcome, null);
});

test('in-flight goal and owner policy changes prevent commitment', async t => {
  const w = workspace(t);
  const k = w.open();
  const other = w.open();
  k.owner.setGoal(goal());
  const [first] = k.worker.propose();
  const f = await issue(w, first, 'pending');
  const input = enroll(w, first, f);
  const changed = k.worker.submit(input);
  w.policies.delete(first.taskId);
  await assert.rejects(changed);
  enroll(w, first, f);
  const expired = k.worker.submit(input);
  w.setTime(now + 100);
  await assert.rejects(expired, /inactive mandate/);
  w.setTime(now);
  const stale = k.worker.submit(input);
  other.owner.setGoal(goal('sample', 2));
  await assert.rejects(stale, /stale/);
  const [second] = k.worker.propose();
  const next = enroll(w, second, await issue(w, second, 'revoke'));
  const revoked = k.worker.submit(next);
  other.owner.revoke('sample', 2);
  await assert.rejects(revoked, /revoked/);
  assert.deepEqual(k.owner.history('sample').map(x => x.outcome), [null, null]);
});

test('two independently accepted tasks compete for one kernel evidence digest', async t => {
  const w = workspace(t);
  const a = w.open(), b = w.open();
  a.owner.setGoal(goal('a'));
  b.owner.setGoal(goal('b'));
  const [x, y] = a.worker.propose();
  const left = enroll(w, x, await issue(w, x, 'left'));
  const right = enroll(w, y, await issue(w, y, 'right'));
  const attempts = await Promise.allSettled([a.worker.submit(left), b.worker.submit(right)]);
  assert.equal(attempts.filter(r => r.status === 'fulfilled').length, 1);
  const winner = attempts.find(r => r.status === 'fulfilled').value;
  assert.equal(winner.accepted, true);
  denied(winner);
  assert.match(attempts.find(r => r.status === 'rejected').reason.message, /evidence already used/);
  const [remaining] = a.worker.propose();
  assert.equal(a.worker.propose().length, 1);
  const loser = remaining.taskId === x.taskId ? left : right;
  w.close(a); w.close(b);
  const restarted = w.open();
  await assert.rejects(restarted.worker.submit(loser), /evidence already used/);
  assert.deepEqual(restarted.worker.propose(), [remaining]);
});
