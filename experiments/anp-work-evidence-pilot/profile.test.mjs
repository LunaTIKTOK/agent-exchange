import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { EXEC, RULE, encode, hash, parse, signed, settlementPrecondition, wire, authenticated, result } from './profile.mjs';

const workerScript = fileURLToPath(new URL('./profile.mjs', import.meta.url));
const receiverScript = fileURLToPath(new URL('./receiver.mjs', import.meta.url));
const artifact = Buffer.from('verified attachment', 'utf8');

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'work-evidence-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = join(dir, 'journal.sqlite');
  const config = join(dir, 'policy.json');
  function keys(name) {
    const pair = generateKeyPairSync('ed25519');
    const path = join(dir, name + '.pem');
    writeFileSync(path, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    return { path, privateKey: pair.privateKey, pem: pair.publicKey.export({ type: 'spki', format: 'pem' }) };
  }
  const buyer = keys('buyer');
  const worker = keys('worker');
  const stranger = keys('stranger');
  const local = ['buyer-1', buyer.pem, 'worker-1', worker.pem, 'task-1', 1, 'mandate-1', 'op-1', 'message-1', 'att-1', RULE, hash(artifact), encode(artifact), 100, 200, false];
  const provision = () => writeFileSync(config, wire(local));
  provision();
  function statement(bytes = artifact) {
    return [EXEC, 'worker-1', 'task-1', 1, 'mandate-1', 'op-1', RULE, hash(artifact), 'message-1', {
      attachment_id: 'att-1',
      mime_type: 'text/plain',
      size: String(bytes.length),
      digest: { alg: 'sha-256', value_b64u: hash(bytes) },
      access_info: { object_uri: 'https://fixtures.invalid/object-1' },
      encryption_info: { mode: 'none' }
    }];
  }
  function submit(s = statement(), bytes = artifact, signer = worker) {
    const child = spawnSync(process.execPath, [workerScript, signer.path], { input: wire(s) });
    assert.equal(child.status, 0, child.stderr.toString());
    return wire([parse(child.stdout), encode(bytes)]);
  }
  function run(input, time = 150, crash = false, signer = buyer) {
    return spawnSync(process.execPath, [receiverScript, db, config, signer.path, String(time), ...(crash ? ['--exit-after-commit'] : [])], { input });
  }
  function refuse(input, reason, time, signer) {
    const child = run(input, time, false, signer);
    assert.equal(child.status, 1, child.stderr.toString());
    assert.equal(child.stdout.length, 0);
    if (reason) assert.match(child.stderr.toString(), reason);
  }
  function rows() {
    const journal = new DatabaseSync(db, { readOnly: true });
    try { return journal.prepare('SELECT * FROM receipts').all(); }
    finally { journal.close(); }
  }
  // Test-only replacement leaves the original request digest in place.
  function replaceReceipt(bytes) {
    const journal = new DatabaseSync(db);
    try {
      const update = journal.prepare('UPDATE receipts SET receipt=? WHERE operation=?').run(bytes, 'op-1');
      assert.equal(update.changes, 1);
    } finally {
      journal.close();
    }
  }
  return { buyer, worker, stranger, local, provision, statement, submit, run, refuse, rows, replaceReceipt };
}

test('commit survives lost response, exact replay bypasses new acceptance, work stays fenced', t => {
  const f = fixture(t);
  const s = f.statement();
  const input = f.submit(s);
  const lost = f.run(input, 150, true);
  assert.equal(lost.status, 73, lost.stderr.toString());
  assert.equal(lost.stdout.length, 0);
  const rows = f.rows();
  assert.equal(rows.length, 1);
  const saved = Buffer.from(rows[0].receipt);
  f.local[15] = true;
  f.provision();
  const recovered = f.run(input, 300);
  assert.equal(recovered.status, 0, recovered.stderr.toString());
  assert.deepEqual(recovered.stdout, saved);
  assert.deepEqual(f.run(input, 300).stdout, saved);
  const receipt = parse(saved);
  assert.equal(settlementPrecondition(receipt, f.buyer.pem, 'buyer-1', s), true);
  assert.equal(settlementPrecondition(receipt, f.stranger.pem, 'buyer-1', s), false);
  const changed = f.statement();
  changed[5] = 'op-2';
  assert.equal(settlementPrecondition(receipt, f.buyer.pem, 'buyer-1', changed), false);
  f.refuse(f.submit(changed), /work fenced/);
  changed[3] = 2;
  f.local[5] = 2;
  f.local[7] = 'op-2';
  f.local[15] = false;
  f.provision();
  f.refuse(f.submit(changed), /work fenced/);
  const other = Buffer.from('different upload');
  f.refuse(f.submit(f.statement(other), other), /operation conflict/);
  assert.equal(f.rows().length, 1);
});

test('valid execution can fail the independent buyer predicate', t => {
  const f = fixture(t);
  const bytes = Buffer.from('verified attachment!');
  const s = f.statement(bytes);
  const input = f.submit(s, bytes);
  const child = f.run(input);
  assert.equal(child.status, 0, child.stderr.toString());
  const receipt = parse(child.stdout);
  assert.equal(authenticated(receipt, f.buyer.pem, result)[9], 'rejected');
  assert.equal(settlementPrecondition(receipt, f.buyer.pem, 'buyer-1', s), false);
  f.local[15] = true;
  f.provision();
  const recovered = f.run(input, 300);
  assert.equal(recovered.status, 0, recovered.stderr.toString());
  assert.deepEqual(recovered.stdout, child.stdout);
  f.refuse(f.submit(), /operation conflict/);
  const next = f.statement();
  next[3] = 2;
  next[5] = 'op-2';
  f.refuse(f.submit(next), /work fenced/);
});

test('signature, pins, bindings, integrity and current mandate are independent checks', t => {
  const f = fixture(t);
  const input = f.submit();
  const damaged = parse(input);
  damaged[0][1] = encode(Buffer.alloc(64));
  f.refuse(wire(damaged), /invalid signature/);
  f.refuse(f.submit(f.statement(), artifact, f.stranger), /invalid signature/);
  f.refuse(f.submit(f.statement(), Buffer.from('Verified attachment')), /integrity/);
  for (const [index, value, reason] of [[1, 'worker-2', /identity/], [2, 'task-2', /identity/], [3, 2, /unprovisioned/], [4, 'mandate-2', /mandate/], [5, 'op-2', /unprovisioned/], [7, hash(Buffer.from('other')), /criterion/], [8, 'message-2', /attachment identity/]]) {
    const s = f.statement();
    s[index] = value;
    f.refuse(f.submit(s), reason);
  }
  const s = f.statement();
  s[9].attachment_id = 'att-2';
  f.refuse(f.submit(s), /attachment identity/);
  f.refuse(input, /buyer key mismatch/, 150, f.stranger);
  f.refuse(input, /inactive/, 99);
  f.refuse(input, /inactive/, 200);
  f.local[15] = true;
  f.provision();
  f.refuse(input, /inactive/);
  assert.equal(f.rows().length, 0);
});

test('even correctly signed malformed statements fail closed', t => {
  const f = fixture(t);
  // Bypass worker-side validation to exercise the receiver independently.
  const mutations = [
    s => { s[3] = '1'; },
    s => { s[6] = 'caller-defined-rule'; },
    s => { s[9].size = 19; },
    s => { s[9].size = '019'; },
    s => { s[9].size = '20'; },
    s => { s[9].digest.value_b64u = 'bad='; },
    s => { s[9].digest.value_b64u = encode(Buffer.alloc(31)); },
    s => { s[9].digest.alg = 'sha-1'; },
    s => { s[9].encryption_info.mode = 'object-e2ee'; },
    s => { s[9].access_info.object_uri = 'http://fixtures.invalid/object-1'; },
    s => { s[9].extra = true; },
    s => { delete s[9].mime_type; },
    s => { s.push(null); }
  ];
  for (const mutate of mutations) {
    const s = f.statement();
    mutate(s);
    f.refuse(wire([signed(s, f.worker.privateKey), encode(artifact)]));
  }
  const valid = f.submit().toString();
  f.refuse(Buffer.from(valid.replace('"size":', '"size":"19","size":')), /noncanonical/);
  f.refuse(Buffer.from(valid + '\n'), /noncanonical/);
  const ok = f.run(Buffer.from(valid), 100);
  assert.equal(ok.status, 0, ok.stderr.toString());
  assert.equal(f.rows().length, 1);
});

test('buyer and worker require distinct actor IDs and distinct signing keys', t => {
  const f = fixture(t);
  const input = f.submit();
  f.local[0] = 'worker-1';
  f.provision();
  f.refuse(input, /identities must differ/);

  f.local[0] = 'buyer-1';
  f.local[1] = f.worker.pem;
  f.provision();
  f.refuse(input, /keys must differ/, 150, f.worker);

  // Different line endings still encode the same public key.
  f.local[1] = f.worker.pem.replace(/\r?\n/g, '\r\n');
  f.provision();
  f.refuse(input, /keys must differ/, 150, f.worker);

  f.local[1] = f.buyer.pem;
  f.provision();
  const accepted = f.run(input);
  assert.equal(accepted.status, 0, accepted.stderr.toString());
  assert.equal(f.rows().length, 1);
  assert.equal(settlementPrecondition(parse(accepted.stdout), f.buyer.pem, 'buyer-1', f.statement()), true);
});

test('historical replay requires the original buyer identity and public key', t => {
  const f = fixture(t);
  const input = f.submit();
  const original = f.run(input);
  assert.equal(original.status, 0, original.stderr.toString());
  f.local[15] = true;
  f.local[0] = 'buyer-2';
  f.provision();
  f.refuse(input, /receipt binding mismatch/, 300);
  assert.equal(settlementPrecondition(parse(original.stdout), f.buyer.pem, 'buyer-2', f.statement()), false);

  f.local[0] = 'buyer-1';
  f.local[1] = f.stranger.pem;
  f.provision();
  // The replacement signing key matches the replacement pin.
  f.refuse(input, /invalid signature/, 300, f.stranger);
  assert.equal(f.rows().length, 1);
  assert.deepEqual(Buffer.from(f.rows()[0].receipt), original.stdout);

  f.local[1] = f.buyer.pem;
  f.provision();
  const restored = f.run(input, 300);
  assert.equal(restored.status, 0, restored.stderr.toString());
  assert.deepEqual(restored.stdout, original.stdout);
});

test('replay verifies stored signatures, canonical bytes and exact execution bindings', t => {
  const f = fixture(t);
  const s = f.statement();
  const input = f.submit(s);
  const original = f.run(input);
  assert.equal(original.status, 0, original.stderr.toString());
  const [r] = parse(original.stdout);

  f.replaceReceipt(wire([r, encode(Buffer.alloc(64))]));
  f.refuse(input, /invalid signature/);
  f.replaceReceipt(Buffer.concat([original.stdout, Buffer.from('\n')]));
  f.refuse(input, /noncanonical/);

  // Keep the repeated result fields unchanged while varying the full execution.
  const other = f.statement();
  other[9].access_info.object_uri = 'https://fixtures.invalid/object-2';
  const differentExecution = [...r];
  differentExecution[2] = hash(wire(other));
  const otherReceipt = signed(differentExecution, f.buyer.privateKey);
  assert.equal(settlementPrecondition(otherReceipt, f.buyer.pem, 'buyer-1', other), true);
  assert.equal(settlementPrecondition(otherReceipt, f.buyer.pem, 'buyer-1', s), false);
  f.replaceReceipt(wire(otherReceipt));
  f.refuse(input, /receipt binding mismatch/);

  // A matching execution digest alone cannot excuse inconsistent result fields.
  const inconsistent = [...r];
  inconsistent[6] = 'op-2';
  const inconsistentReceipt = signed(inconsistent, f.buyer.privateKey);
  assert.equal(settlementPrecondition(inconsistentReceipt, f.buyer.pem, 'buyer-1', s), false);
  f.replaceReceipt(wire(inconsistentReceipt));
  f.refuse(input, /receipt binding mismatch/);
  assert.deepEqual(Buffer.from(f.rows()[0].receipt), wire(inconsistentReceipt));

  f.replaceReceipt(original.stdout);
  const restored = f.run(input);
  assert.equal(restored.status, 0, restored.stderr.toString());
  assert.deepEqual(restored.stdout, original.stdout);
  assert.equal(f.rows().length, 1);
});
