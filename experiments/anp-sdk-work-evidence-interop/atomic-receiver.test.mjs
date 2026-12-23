// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { createDidWbaDocument, DidProfile, generateRfc9421OriginProof, VM_KEY_AUTH } from '@awiki/anp-typescript-sdk';
import { EXEC, RULE, authenticated, encode, hash, parse, signed, tuple, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { RECEIPT, receive } from './atomic-receiver.mjs';

const worker = generateKeyPairSync('ed25519');
const buyer = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const pub = pair => pair.publicKey.export({ type: 'spki', format: 'pem' });
const priv = pair => pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
const criterion = Buffer.from('synthetic work evidence\n');
const now = Math.floor(Date.now() / 1000);
const late = now + 200;

function attachment(attachment_id, mime_type, bytes, object_uri) {
  return { attachment_id, mime_type, size: String(bytes.length),
    digest: { alg: 'sha-256', value_b64u: hash(bytes) },
    access_info: { object_uri }, encryption_info: { mode: 'none' } };
}

async function sender() {
  const { didDocument: doc, keys } = await createDidWbaDocument('sender.example', {
    didProfile: DidProfile.E1, pathSegments: ['sender'], enableE2ee: false
  });
  const auth = doc.authentication[0];
  const keyId = typeof auth === 'string' ? auth : auth.id;
  const key = keys[keyId.slice(doc.id.length + 1)] ?? keys[VM_KEY_AUTH];
  assert.ok(key?.privateKeyPem);
  return async ({ operation = 'operation-1', task = 'task-1', attempt = 1,
    nonce = 'synthetic-nonce-0001', artifact = criterion, signer = worker } = {}) => {
    const local = attachment('artifact', 'text/plain', artifact, 'https://fixtures.invalid/artifact');
    const expectedExecution = [EXEC, 'worker-1', task, attempt, 'mandate-1', operation,
      RULE, hash(criterion), 'message-1', local];
    const origin = { didDocument: doc, senderDid: doc.id, recipientDid: 'did:wba:buyer.example',
      messageId: 'message-1', operationId: operation, artifactId: 'artifact', envelopeId: 'execution',
      artifactUri: 'https://objects.example/work/artifact.txt',
      envelopeUri: 'https://objects.example/work/execution.json', workerPem: pub(worker), expectedExecution };
    const policy = wire([origin, 'buyer-1', pub(buyer), encode(criterion), now - 30, now + 100, false]);
    const envelope = wire(signed(expectedExecution, signer.privateKey));
    const method = 'direct.send';
    const meta = { profile: 'anp.direct.base.v1', security_profile: 'transport-protected',
      sender_did: doc.id, target: { kind: 'agent', did: origin.recipientDid },
      operation_id: operation, message_id: origin.messageId, created_at: new Date(now * 1000).toISOString(),
      content_type: 'application/anp-attachment-manifest+json' };
    const body = { payload: { attachments: [
      attachment('artifact', 'text/plain', artifact, origin.artifactUri),
      attachment('execution', 'application/json', envelope, origin.envelopeUri)
    ] } };
    const origin_proof = await generateRfc9421OriginProof(method, meta, body, key.privateKeyPem,
      keyId, { created: now - 10, expires: now + 60, nonce });
    return { policy, packet: wire({ method, meta, body, origin_proof }), artifact: Buffer.from(artifact), envelope, keyId, nonce };
  };
}

function submit(path, f, time = now, key = priv(buyer)) {
  return receive(path, f.policy, key, f.packet, f.artifact, f.envelope, time);
}

function edit(bytes, change) {
  const value = parse(bytes);
  change(value);
  return wire(value);
}

function sql(path, fn) {
  const db = new DatabaseSync(path);
  try { return fn(db); } finally { db.close(); }
}

function rows(path) {
  return sql(path, db => db.prepare('SELECT * FROM atomic_receipts').all());
}

function verifyReceipt(bytes, f, verdict, time = now) {
  const [origin] = parse(f.policy);
  const s = authenticated(parse(bytes), pub(buyer), x => tuple(x, 16));
  assert.deepEqual(s, [RECEIPT, 'buyer-1', origin.senderDid, origin.operationId,
    origin.expectedExecution[2], origin.expectedExecution[3], hash(f.packet), hash(f.artifact),
    hash(f.envelope), hash(f.policy), f.keyId, f.nonce, now - 10, now + 60, verdict, time]);
}

const moduleUrl = new URL('./atomic-receiver.mjs', import.meta.url).href;
const childProgram = `
  import { receive } from ${JSON.stringify(moduleUrl)};
  if (process.send) process.send('ready');
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  const [path, inputs, time, fault] = JSON.parse(input);
  try {
    const receipt = await receive(path, ...inputs.map(x => Buffer.from(x, 'base64url')), time, fault);
    process.stdout.write(JSON.stringify({ receipt: receipt.toString('base64url') }));
  } catch (error) {
    process.stdout.write(JSON.stringify({ error: error.message }));
  }
  if (process.connected) process.disconnect();
`;
const childArgs = ['--input-type=module', '-e', childProgram];

function childInput(path, f, fault) {
  const inputs = [f.policy, Buffer.from(priv(buyer)), f.packet, f.artifact, f.envelope].map(encode);
  return wire([path, inputs, now, fault]);
}

function crash(path, f, fault) {
  const result = spawnSync(process.execPath, childArgs, {
    input: childInput(path, f, fault), timeout: 20000
  });
  assert.ifError(result.error);
  assert.equal(result.status, fault === 'before-commit' ? 72 : 73, result.stderr.toString());
  assert.equal(result.stdout.length, 0);
}

// Both processes load the receiver before either receives its submission.
async function race(path, fixtures) {
  const children = fixtures.map(() => spawn(process.execPath, childArgs, {
    stdio: ['pipe', 'pipe', 'pipe', 'ipc'], timeout: 20000
  }));
  const ready = [];
  const results = children.map(child => {
    let output = '', diagnostic = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.on('data', chunk => { diagnostic += chunk; });
    ready.push(new Promise((resolve, reject) => {
      child.once('message', message => message === 'ready' ? resolve() : reject(new Error('unexpected child message')));
      child.once('error', reject);
      child.once('close', () => reject(new Error('child exited before ready: ' + diagnostic)));
    }));
    return new Promise((resolve, reject) => {
      child.once('error', reject);
      child.stdin.once('error', reject);
      child.once('close', code => {
        try {
          assert.equal(code, 0, diagnostic);
          resolve(JSON.parse(output));
        } catch (error) { reject(error); }
      });
    });
  });
  const completed = Promise.all(results);
  completed.catch(() => {});
  try {
    await Promise.all(ready);
    children.forEach((child, i) => child.stdin.end(childInput(path, fixtures[i])));
    return await completed;
  } finally {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill();
    await Promise.allSettled(results);
  }
}

test('atomic offline origin and work acceptance', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'anp-atomic-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = name => join(dir, name + '.sqlite');
  const fixture = await sender();
  const good = await fixture();

  await t.test('accept, authenticate, and recover identical historical bytes', async () => {
    const path = file('accept');
    const receipt = await submit(path, good);
    verifyReceipt(receipt, good, 'accepted');
    assert.deepEqual(await submit(path, good), receipt);
    assert.deepEqual(await submit(path, good, late), receipt);
    await assert.rejects(submit(path, good, now - 1), /verification time in future/);
    const [row] = rows(path);
    assert.equal(row.nonce, good.nonce);
    assert.equal(row.verified_at, now);
    assert.deepEqual(Buffer.from(row.receipt), receipt);
    assert.equal(rows(path).length, 1);
  });

  await t.test('authentic work can fail the independent criterion', async () => {
    const path = file('reject');
    const f = await fixture({ artifact: Buffer.from('different synthetic output') });
    const receipt = await submit(path, f);
    verifyReceipt(receipt, f, 'rejected');
    assert.deepEqual(await submit(path, f, late), receipt);
    await assert.rejects(submit(path, await fixture({ operation: 'operation-2', nonce: 'synthetic-nonce-0002' })), /work fenced/);
    await assert.rejects(submit(path, await fixture({ operation: 'operation-3', task: 'task-3' })), /nonce replay/);
    assert.equal(rows(path).length, 1);
  });

  await t.test('operation conflict, nonce replay, and task fence', async () => {
    const path = file('fences');
    await submit(path, good);
    const changed = await fixture({ nonce: 'synthetic-nonce-0002' });
    await assert.rejects(submit(path, changed), /operation conflict/);
    const replay = await fixture({ operation: 'operation-2', task: 'task-2' });
    await assert.rejects(submit(path, replay), /nonce replay/);
    const next = await fixture({ operation: 'operation-3', attempt: 2, nonce: 'synthetic-nonce-0003' });
    await assert.rejects(submit(path, next), /work fenced/);
    const sameOperation = await fixture({ attempt: 2, nonce: 'synthetic-nonce-0004' });
    await assert.rejects(submit(path, sameOperation), /operation conflict/);
    assert.equal(rows(path).length, 1);
  });

  await t.test('invalid evidence, trust pins, key separation and time', async () => {
    const path = file('invalid');
    const bad = { ...good, packet: edit(good.packet, p => {
      p.meta.created_at = new Date((now - 1) * 1000).toISOString();
    }) };
    await assert.rejects(submit(path, bad), /invalid origin proof/);
    await assert.rejects(submit(path, { ...good, artifact: Buffer.from('changed') }), /attachment bytes mismatch/);
    await assert.rejects(submit(path, { ...good, envelope: Buffer.from('[]') }), /attachment bytes mismatch/);
    await assert.rejects(submit(path, await fixture({ signer: other })), /invalid signature/);
    await assert.rejects(submit(path, good, now, priv(other)), /buyer key mismatch/);
    await assert.rejects(submit(path, good, now + 60), /outside signed interval/);
    await assert.rejects(submit(path, good, late), /mandate inactive/);
    await assert.rejects(submit(path, good, now - 31), /mandate inactive/);
    for (const [change, reason] of [
      [p => { p[6] = true; }, /mandate inactive/],
      [p => { p[2] = pub(worker); }, /keys must differ/],
      [p => { p[1] = 'worker-1'; }, /identities must differ/],
      [p => { p[3] = encode(Buffer.from('other')); }, /criterion/],
      [p => { p[0].workerPem = pub(other); }, /invalid signature/],
      [p => { p[0].expectedExecution[3]++; }, /unexpected execution/],
      [p => { p[0].senderDid = 'did:wba:other.example'; }, /sender document mismatch/]
    ]) await assert.rejects(submit(path, { ...good, policy: edit(good.policy, change) }), reason);
    await assert.rejects(submit(path, { ...good, packet: Buffer.concat([good.packet, Buffer.from(' ')]) }), /noncanonical/);
    await assert.rejects(submit(path, { ...good, artifact: Buffer.alloc(1048577) }), /size/);
    assert.equal(rows(path).length, 0);
  });

  await t.test('historical lookup cannot bypass changed pins or receipt authentication', async () => {
    const path = file('tamper');
    const original = await submit(path, good);
    for (const change of [
      p => { p[2] = pub(other); }, p => { p[0].workerPem = pub(other); },
      p => { p[5]++; }, p => { p[6] = true; }, p => { p[0].recipientDid = 'did:wba:other.example'; }
    ]) await assert.rejects(submit(path, { ...good, policy: edit(good.policy, change) }, late), /operation conflict/);
    await assert.rejects(submit(path, { ...good, artifact: Buffer.from('changed') }, late), /operation conflict/);
    await assert.rejects(submit(path, { ...good, envelope: Buffer.from('[]') }, late), /operation conflict/);
    const replace = bytes => sql(path, db => db.prepare('UPDATE atomic_receipts SET receipt=?').run(bytes));
    const [statement, signature] = parse(original);
    const damaged = Buffer.from(signature, 'base64url');
    damaged[0] ^= 1;
    for (const bytes of [
      edit(original, r => { r[0][14] = 'rejected'; }),
      wire([statement, encode(damaged)]),
      wire(signed(statement, other.privateKey))
    ]) {
      replace(bytes);
      await assert.rejects(submit(path, good, late), /invalid signature/);
    }
    for (const [i, value] of statement.entries()) {
      const changed = [...statement];
      changed[i] = i === 14 ? 'rejected' : typeof value === 'number' ? value + 1 :
        i >= 6 && i <= 9 ? hash(Buffer.from('substitute')) : value + '-changed';
      replace(wire(signed(changed, buyer.privateKey)));
      await assert.rejects(submit(path, good, late), /receipt binding mismatch/, `field ${i}`);
    }
    replace(original);
    sql(path, db => db.prepare('UPDATE atomic_receipts SET nonce=?').run('changed-nonce'));
    await assert.rejects(submit(path, good, late), /stored nonce mismatch/);
    sql(path, db => db.prepare('UPDATE atomic_receipts SET nonce=?, verified_at=?').run(good.nonce, now + 1));
    await assert.rejects(submit(path, good, late), /receipt binding mismatch/);
    sql(path, db => db.prepare('UPDATE atomic_receipts SET verified_at=?').run(now));
    assert.deepEqual(await submit(path, good, late), original);
  });

  await t.test('caller mutation after invocation cannot change the decision', async () => {
    const f = await fixture();
    const original = { ...f };
    for (const k of ['policy', 'packet', 'artifact', 'envelope']) original[k] = Buffer.from(f[k]);
    const key = Buffer.from(priv(buyer));
    const pending = submit(file('snapshot'), f, now, key);
    for (const k of ['policy', 'packet', 'artifact', 'envelope']) f[k].fill(0);
    key.fill(0);
    verifyReceipt(await pending, original, 'accepted');
  });

  await t.test('overlapping callers converge on one historical verdict', async () => {
    const path = file('race');
    const [a, b] = await Promise.all([submit(path, good), submit(path, good)]);
    assert.deepEqual(a, b);
    verifyReceipt(a, good, 'accepted');
    assert.equal(rows(path).length, 1);
  });

  await t.test('independent processes recover the same committed receipt', async () => {
    const path = file('process-identical');
    const [a, b] = await race(path, [good, good]);
    assert.ok(a.receipt, a.error);
    assert.deepEqual(a, b);
    const receipt = Buffer.from(a.receipt, 'base64url');
    verifyReceipt(receipt, good, 'accepted');
    assert.equal(rows(path).length, 1);
    assert.deepEqual(Buffer.from(rows(path)[0].receipt), receipt);
    assert.deepEqual(await submit(path, good, late), receipt);
  });

  for (const [name, options, reason] of [
    ['task', { operation: 'operation-2', attempt: 2, nonce: 'synthetic-nonce-0002' }, 'work fenced'],
    ['nonce', { operation: 'operation-2', task: 'task-2' }, 'nonce replay'],
    ['operation', { task: 'task-2', nonce: 'synthetic-nonce-0002' }, 'operation conflict']
  ]) {
    await t.test(`independent processes enforce the ${name} fence`, async () => {
      const path = file('process-' + name);
      const fixtures = [good, await fixture(options)];
      const outcomes = await race(path, fixtures);
      assert.equal(outcomes.filter(x => x.receipt).length, 1, JSON.stringify(outcomes));
      const winner = outcomes.findIndex(x => x.receipt);
      const loser = 1 - winner;
      assert.deepEqual(outcomes[loser], { error: reason });
      const f = fixtures[winner];
      const receipt = Buffer.from(outcomes[winner].receipt, 'base64url');
      verifyReceipt(receipt, f, 'accepted');
      const saved = rows(path);
      assert.equal(saved.length, 1);
      const [origin] = parse(f.policy);
      assert.equal(saved[0].operation, origin.operationId);
      assert.equal(saved[0].task, origin.expectedExecution[2]);
      assert.equal(saved[0].attempt, origin.expectedExecution[3]);
      assert.equal(saved[0].nonce, f.nonce);
      assert.deepEqual(Buffer.from(saved[0].receipt), receipt);
      assert.deepEqual(await submit(path, f, late), receipt);
      await assert.rejects(submit(path, fixtures[loser]), { message: reason });
      assert.deepEqual(rows(path), saved);
    });
  }

  await t.test('child exits after durable commit before response', async () => {
    const path = file('after');
    crash(path, good, 'after-commit');
    const [row] = rows(path);
    const saved = Buffer.from(row.receipt);
    verifyReceipt(saved, good, 'accepted');
    assert.deepEqual(await submit(path, good, late), saved);
    assert.equal(rows(path).length, 1);
  });

  await t.test('child exits with uncommitted insert and consumes no fence', async () => {
    const path = file('before');
    crash(path, good, 'before-commit');
    assert.equal(rows(path).length, 0);
    await assert.rejects(submit(path, good, late), /mandate inactive/);
    verifyReceipt(await submit(path, good), good, 'accepted');
    assert.equal(rows(path).length, 1);
  });
});
