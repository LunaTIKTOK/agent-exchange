// durable.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import {
  createHash, generateKeyPairSync, randomBytes, randomUUID, sign
} from 'node:crypto';
import {
  mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync,
  appendFileSync, linkSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import {
  loadSDK, quote, trustedFixture, ownerGrant
} from '../cognitive-x402-guard/demo.mjs';
import {
  createGuard, commitment
} from '../cognitive-x402-guard/guard.mjs';
import { verifyDelivery } from '../inam-delivery-interop/verifier.mjs';
import {
  initializeAuthority, provision, inspect, readAudit, observeLedger, runDurable
} from './durable.mjs';

// Run with node --test durable.test.mjs and the existing pinned
// X402_SDK_PACKAGE. No substitute SDK, payment scheme or verifier is used.
//
// The demo and verifier source were not supplied here. The fixture adapter
// below uses the existing signed demo receipt as its structural template.
// Its compatibility with those local modules requires running these tests.

const SELF = fileURLToPath(import.meta.url);
const alphabet =
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function sha(text) {
  return 'sha256:' + createHash('sha256').update(text, 'utf8').digest('hex');
}

function jcs(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(jcs).join(',') + ']';
  return '{' + Object.keys(value).sort().map(key =>
    JSON.stringify(key) + ':' + jcs(value[key])).join(',') + '}';
}

function base58(bytes) {
  let value = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let result = '';
  while (value > 0n) {
    result = alphabet[Number(value % 58n)] + result;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    result = '1' + result;
  }
  return result;
}

function signer() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const multibase = 'z' + base58(Buffer.concat([
    Buffer.from([0xed, 0x01]), raw
  ]));
  return {
    id: 'did:key:' + multibase,
    multibase,
    privateKey,
    raw
  };
}

// Exact signed content projection from the existing pinned INAM verifier.
// Operational status/dispute/visibility are not part of either preimage.
function signedLedgerReceipt(template, observed, actors, jobId) {
  const { method, url, body } = observed.request;
  const parsed = new URL(url);
  const identity = {
    jobId,
    agentA: { id: actors[0].id, role: 'requester' },
    agentB: { id: actors[1].id, role: 'worker' },
    task: { ...structuredClone(template.task),
      specHash: sha(method + ' ' + parsed.pathname + parsed.search + '\n' + body) },
    result: { ...structuredClone(template.result),
      outputHash: sha(observed.response.body) },
    verification: structuredClone(template.verification)
  };
  const content = {
    receiptVersion: '1.0', receiptId: sha(jcs(identity)), ...identity
  };
  const message = Buffer.from(jcs(content), 'utf8');
  const receipt = {
    ...content,
    signatures: {
      agentA: sign(null, message, actors[0].privateKey).toString('base64'),
      agentB: sign(null, message, actors[1].privateKey).toString('base64')
    }
  };
  assert.equal(verifyDelivery(receipt, observed).verdict,
    'weighs-against-claim',
    'Independent Ed25519 receipt must pass the actual INAM verifier');
  return receipt;
}

async function sdk() {
  const loaded = await loadSDK();
  const Client = loaded.x402Client ?? loaded.default?.x402Client ?? loaded;
  assert.equal(typeof Client, 'function');
  return Client;
}

function withDatabase(path, action, readOnly = false) {
  const db = new DatabaseSync(path, { readOnly, timeout: 1000 });
  try {
    return action(db);
  } finally {
    db.close();
  }
}

function createReceiver(path, intent, options = {}) {
  const {
    credits = [{
      eventId: 'event-1',
      amountAtomic: intent.expectedAtomic
    }],
    afterAtomic = String(BigInt(intent.beforeAtomic) +
      BigInt(intent.expectedAtomic)),
    beforeAtomic = intent.beforeAtomic
  } = options;

  withDatabase(path, db => {
    db.exec(`
      PRAGMA journal_mode=DELETE;
      CREATE TABLE ledger_identity(ledger_id TEXT);
      CREATE TABLE balance_snapshot(
        account TEXT, asset TEXT, before_atomic TEXT, after_atomic TEXT
      );
      CREATE TABLE credits(
        event_id TEXT PRIMARY KEY, work_id TEXT,
        account TEXT, asset TEXT, amount_atomic TEXT
      );
    `);
    db.prepare('INSERT INTO ledger_identity VALUES(?)').run(intent.ledgerId);
    db.prepare('INSERT INTO balance_snapshot VALUES(?,?,?,?)')
      .run(intent.account, intent.asset, beforeAtomic, afterAtomic);
    const insert = db.prepare('INSERT INTO credits VALUES(?,?,?,?,?)');
    for (const row of credits) {
      insert.run(row.eventId, row.workId ?? intent.workId,
        row.account ?? intent.account, row.asset ?? intent.asset,
        row.amountAtomic);
    }
  });
}

async function demoInputs() {
  const q = await quote();
  const fixture = await trustedFixture();
  const evidence = fixture.evidence ?? fixture;
  assert.ok(evidence.receipt && evidence.observed,
    'Expected trustedFixture to provide prior receipt and observation');
  assert.equal(verifyDelivery(evidence.receipt, evidence.observed).verdict,
    'weighs-against-claim');

  // Accommodate positional and named demo fixture arguments without
  // substituting a grant or bypassing the existing ownerGrant helper.
  const operationId = 'op-' + randomUUID();
  const now = fixture.now ?? Date.now();
  const variants = [
    () => ownerGrant(q, evidence, operationId, now),
    () => ownerGrant(operationId, q, evidence, now),
    () => ownerGrant(operationId, evidence, q, now),
    () => ownerGrant(evidence, q, operationId, now),
    () => ownerGrant(q, fixture, operationId, now),
    () => ownerGrant(operationId, fixture, now),
    () => ownerGrant(fixture, operationId, now),
    () => ownerGrant(evidence, operationId, now),
    () => ownerGrant({
      operationId, quote: q, paymentRequired: q,
      evidence, fixture, now, clock: () => now
    }),
    () => ownerGrant(fixture),
    () => ownerGrant(evidence),
    () => ownerGrant()
  ];

  for (const make of variants) {
    try {
      const g = await make();
      if (g?.prior?.receiptId !== evidence.receipt.receiptId ||
          g.prior.observedDigest !== commitment(evidence.observed) ||
          commitment(g.paymentRequired) !== commitment(q) ||
          !Number.isSafeInteger(g.expiresAt) ||
          !Number.isSafeInteger(g.prior.evidenceExpiresAt)) continue;
      const grant = structuredClone(g);
      grant.operationId = operationId;
      const clockTime = Math.min(now, grant.expiresAt - 1,
        grant.prior.evidenceExpiresAt - 1);
      assert.ok(Number.isSafeInteger(clockTime) && clockTime >= 0);
      return {
        q, evidence: {
          receipt: evidence.receipt,
          observed: evidence.observed
        },
        grant,
        now: clockTime
      };
    } catch {
      // Only select an actual ownerGrant result bound to the actual fixture.
    }
  }
  assert.fail('Cannot resolve local demo ownerGrant signature');
}

function newAuthority(dir, name = 'authority') {
  const config = {
    path: join(dir, `${name}.sqlite`),
    anchorPath: join(dir, `${name}-owner.sqlite`),
    authorityId: 'authority-' + randomUUID(),
    generation: 1
  };
  initializeAuthority(config);
  return config;
}

function configOf({ path, anchorPath, authorityId, generation }) {
  return { path, anchorPath, authorityId, generation };
}

function anchorRow(options) {
  return withDatabase(options.anchorPath, db =>
    ({ ...db.prepare('SELECT * FROM owner_anchor').get() }), true);
}

async function fixture(t, receiver = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'durable-synthetic-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const { q, evidence, grant, now } = await demoInputs();
  const ledgerPath = join(dir, 'receiver.sqlite');
  const config = newAuthority(dir);
  const intent = {
    ledgerId: 'synthetic-ledger',
    workId: 'work-' + randomUUID(),
    account: 'synthetic-receiver',
    asset: 'synthetic-unit',
    expectedAtomic: '25',
    beforeAtomic: '100'
  };
  createReceiver(ledgerPath, intent, receiver);
  const observed = observeLedger({ ledgerPath, intent });
  const actors = [signer(), signer()];
  const jobId = 'ledger-' + randomUUID();
  const ledgerReceipt = signedLedgerReceipt(
    evidence.receipt, observed, actors, jobId
  );
  const owner = {
    grant,
    intent,
    ledgerPath,
    ledgerPin: {
      receiptId: ledgerReceipt.receiptId,
      requesterId: actors[0].id,
      workerId: actors[1].id,
      jobId,
      expiresAt: now + 60000
    }
  };
  const key = randomBytes(32);
  const clock = () => now;
  const expectedHead = provision({ ...config, owner, key, clock });
  const x402Client = await sdk();
  const options = {
    ...config, owner, key, expectedHead, x402Client,
    quote: q, evidence, ledgerReceipt, clock
  };
  return { dir, options, observed, now, actors };
}

function authorityRow(options) {
  return withDatabase(options.path, db =>
    db.prepare(`
      SELECT operation_id,binding,state,head,seq
      FROM operations WHERE operation_id=?
    `).get(options.owner.grant.operationId), true);
}

function anchored(options, result) {
  return { ...options, expectedHead: result.head };
}

function assertQuarantined(options, result) {
  assert.equal(result.state, 'QUARANTINED');
  assert.equal(result.schemeCalls, 0);
  const audit = readAudit(anchored(options, result));
  assert.equal(audit.events.at(-1).state, 'QUARANTINED');
  assert.equal(audit.events.at(-1).schemeCalls, 0);
  assert.equal(authorityRow(options).head, result.head);
}

function corruptSignature(receipt) {
  const result = structuredClone(receipt);
  const signature = Buffer.from(result.signatures.agentB, 'base64');
  signature[0] ^= 1;
  result.signatures.agentB = signature.toString('base64');
  return result;
}

function workerInput(f, name = 'worker') {
  const { dir, options, now } = f;
  const input = join(dir, `${name}.json`);
  const marker = join(dir, 'scheme-calls.log');
  const reservation = join(dir, `${name}-reservation-anchor.txt`);
  const {
    owner, key, expectedHead, quote: q, evidence, ledgerReceipt
  } = options;
  writeFileSync(input, JSON.stringify({
    ...configOf(options), owner, key: key.toString('hex'), expectedHead,
    quote: q, evidence, ledgerReceipt, now, marker, reservation
  }), { mode: 0o600, flag: 'wx' });
  return { input, marker, reservation };
}

function launch(input, mode = 'attempt') {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SELF, 'worker', input, mode], {
      env: { ...process.env },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('Synthetic child timed out'));
    }, 30000);
    child.on('error', error => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', code => {
      clearTimeout(timer);
      if (mode.startsWith('crash') && code === 73) {
        resolve({ code });
        return;
      }
      if (code !== 0) {
        reject(new Error(`Worker exited ${code}: ${stderr}\n${stdout}`));
        return;
      }
      try {
        const line = stdout.trim().split(/\r?\n/).at(-1);
        resolve(JSON.parse(line));
      } catch (error) {
        reject(new Error(`${error.message}\n${stdout}\n${stderr}`));
      }
    });
  });
}

async function worker() {
  const input = JSON.parse(readFileSync(process.argv[3], 'utf8'));
  const mode = process.argv[4];
  const Client = await sdk();

  // Instrument only the actual guard's registered synthetic scheme. The
  // existing SDK and original NO_PAYMENT implementation still execute.
  class CountingClient extends Client {
    register(network, scheme, ...rest) {
      assert.equal(network, 'synthetic:local');
      assert.equal(scheme.scheme, 'exact');
      const original = scheme.createPaymentPayload;
      return super.register(network, {
        ...scheme,
        async createPaymentPayload(...args) {
          const result = await original.apply(scheme, args);
          assert.equal(result.payload.synthetic, 'NO_PAYMENT');
          appendFileSync(input.marker, '1\n');
          return result;
        }
      }, ...rest);
    }
  }

  const options = {
    ...configOf(input),
    owner: input.owner,
    key: Buffer.from(input.key, 'hex'),
    expectedHead: input.expectedHead,
    quote: input.quote,
    evidence: input.evidence,
    ledgerReceipt: input.ledgerReceipt,
    x402Client: CountingClient,
    clock: () => input.now
  };
  if (mode.startsWith('crash-')) {
    options.testPhase = (stage, phase) => {
      if (mode === `crash-${stage}-${phase}`) process.exit(73);
    };
  }

  if (mode === 'crash') {
    options.afterReserved = () => {
      // Simulate a trusted host independently recording the committed
      // reservation digest before abrupt process loss. No native dispatch.
      const row = authorityRow(options);
      assert.equal(row.state, 'RESERVED');
      writeFileSync(input.reservation, row.head, {
        flag: 'wx', mode: 0o600
      });
      process.exit(73);
    };
  }

  try {
    const result = await runDurable(options);
    process.stdout.write(JSON.stringify({ ok: true, ...result }) + '\n');
  } catch (error) {
    if (mode === 'expect-global-denial' &&
        /Global authority root mismatch|Owner anchor PENDING/.test(error.message)) {
      process.stdout.write(JSON.stringify({
        ok: false, globalDenied: true
      }) + '\n');
      return;
    }
    if (!/Trusted audit head mismatch/.test(error.message)) throw error;
    process.stdout.write(JSON.stringify({
      ok: false, stale: true, schemeCalls: 0
    }) + '\n');
  }
}

function secondGrant(f) {
  const owner = structuredClone(f.options.owner);
  owner.grant.operationId = 'op-' + randomUUID();
  const options = { ...f.options, owner, key: randomBytes(32) };
  options.expectedHead = provision(options);
  return { ...f, options };
}

async function assertFrozen(options, pattern) {
  const before = readFileSync(options.path);
  assert.throws(() => inspect(options), pattern);
  assert.throws(() => inspect({ ...options, expectedHead: undefined }), pattern);
  assert.throws(() => readAudit(options), pattern);
  await assert.rejects(runDurable(options), pattern);
  const owner = structuredClone(options.owner);
  owner.grant.operationId = 'op-' + randomUUID();
  assert.throws(() => provision({ ...options, owner }), pattern);
  assert.deepEqual(readFileSync(options.path), before);
}

if (process.argv[2] === 'worker') {
  await worker();
} else {
  test('actual native synthetic creation and independently anchored readback',
    async t => {
      const { options, observed } = await fixture(t);
      const before = readFileSync(options.owner.ledgerPath);
      const initial = readAudit(options);
      assert.equal(initial.events.length, 1);
      assert.equal(initial.events[0].state, 'READY');
      assert.equal(initial.events[0].binding, commitment(options.owner));

      const result = await runDurable(options);
      assert.equal(result.state, 'CREATED');
      assert.equal(result.schemeCalls, 1);
      assert.notEqual(result.head, options.expectedHead);
      assert.deepEqual(readFileSync(options.owner.ledgerPath), before);

      const current = anchored(options, result);
      const audit = readAudit(current);
      assert.deepEqual(audit.events.map(e => e.state),
        ['READY', 'RESERVED', 'CREATED']);
      assert.equal(audit.events[1].observation, commitment(observed));
      assert.equal(audit.events[1].receiptId,
        options.owner.ledgerPin.receiptId);
      assert.equal(audit.events[1].quote, commitment(options.quote));
      assert.equal(audit.events[1].evidence, commitment(options.evidence));
      assert.equal(audit.events[2].schemeCalls, 1);
      assert.equal(inspect(current).anchored, true);
      assert.equal(authorityRow(options).head, result.head);

      const status = inspect({
        ...configOf(options), owner: options.owner, key: options.key
      });
      assert.equal(status.authorizing, false);
      assert.equal(status.anchored, false);
      assert.equal(status.observedHead, result.head);
      assert.equal(Object.hasOwn(status, 'head'), false);
      assert.equal(Object.hasOwn(status, 'key'), false);

      await assert.rejects(runDurable(options), /head mismatch/);
      const replay = await runDurable(current);
      assert.equal(replay.blocked, true);
      assert.equal(replay.schemeCalls, 0);
      assert.equal(replay.head, result.head);
      assert.equal(readAudit(current).events.length, 3);
      assert.throws(() => provision(options));
    });

  test('one committed credit cannot qualify separate owner operations',
    async t => {
      const { options, observed, actors } = await fixture(t);
      const { ledgerId, workId } = options.owner.intent;
      const first = await runDurable(options);
      assert.equal(first.state, 'CREATED');
      assert.equal(first.schemeCalls, 1);

      const expected = {
        operation_id: options.owner.grant.operationId,
        binding: commitment(options.owner),
        logical_credit: commitment({ ledgerId, workId }),
        source_event: commitment({ ledgerId, eventId: 'event-1' }),
        source_receipt: commitment(options.ledgerReceipt.receiptId)
      };
      const current = anchored(options, first);
      const audit = readAudit(current);
      assert.deepEqual(audit.events.map(event => event.state),
        ['READY', 'RESERVED', 'CREATED']);
      for (const event of audit.events.slice(1)) {
        assert.equal(event.logicalCredit, expected.logical_credit);
        assert.equal(event.sourceEvent, expected.source_event);
        assert.equal(event.sourceReceipt, expected.source_receipt);
      }

      async function denyReuse(ledgerReceipt) {
        const owner = structuredClone(options.owner);
        owner.grant.operationId = 'op-' + randomUUID();
        owner.ledgerPin.jobId = ledgerReceipt.jobId;
        owner.ledgerPin.receiptId = ledgerReceipt.receiptId;
        const attempt = { ...options, owner, ledgerReceipt };
        attempt.expectedHead = provision(attempt);
        assert.equal(readAudit(attempt).state, 'READY');
        const denied = await runDurable(attempt);
        assertQuarantined(attempt, denied);
        const anchoredDenial = anchored(attempt, denied);
        const events = readAudit(anchoredDenial).events;
        assert.deepEqual(events.map(event => event.state),
          ['READY', 'QUARANTINED']);
        assert.equal(events[1].reason, 'credit-already-reserved');
        assert.equal(events[1].receiptId, ledgerReceipt.receiptId);
        for (const event of events) {
          assert.equal(event.logicalCredit, null);
          assert.equal(event.sourceEvent, null);
          assert.equal(event.sourceReceipt, null);
        }
        const retry = await runDurable(anchoredDenial);
        assert.equal(retry.blocked, true);
        assert.equal(retry.schemeCalls, 0);
        assert.equal(retry.head, denied.head);
      }

      await denyReuse(options.ledgerReceipt);
      const resigned = signedLedgerReceipt(
        options.evidence.receipt, observed, actors, 'ledger-' + randomUUID()
      );
      assert.notEqual(resigned.jobId, options.ledgerReceipt.jobId);
      assert.notEqual(resigned.receiptId, options.ledgerReceipt.receiptId);
      await denyReuse(resigned);

      withDatabase(options.path, db => {
        const claims = () => db.prepare('SELECT * FROM credit_claims')
          .all().map(row => ({ ...row }));
        assert.deepEqual(claims(), [expected]);
        assert.throws(() => db.exec(
          "UPDATE credit_claims SET binding='changed'"
        ), /Immutable credit claim/);
        assert.throws(() => db.exec('DELETE FROM credit_claims'),
          /Immutable credit claim/);
        assert.deepEqual(claims(), [expected]);
      });
      const retry = await runDurable(current);
      assert.equal(retry.blocked, true);
      assert.equal(retry.schemeCalls, 0);
      assert.equal(retry.head, first.head);
    });

  test('baseline guard permits the identical quote despite receiver deficit',
    async t => {
      const { options } = await fixture(t, { afterAtomic: '110' });
      const baseline = createGuard({
        x402Client: options.x402Client,
        grant: options.owner.grant,
        key: options.key,
        clock: options.clock
      });
      const payload = await baseline.createPaymentPayload(
        options.quote, options.evidence
      );
      assert.equal(payload.payload.synthetic, 'NO_PAYMENT');
      assert.equal(baseline.inspect().schemeCalls, 1);

      const result = await runDurable(options);
      assertQuarantined(options, result);
      const events = readAudit(anchored(options, result)).events;
      assert.deepEqual(events.map(e => e.state), ['READY', 'QUARANTINED']);
      assert.equal(events.at(-1).reason, 'credit-contradiction');
    });

  for (const [name, receiver] of [
    ['two independent source events', {
      credits: [
        { eventId: 'one', amountAtomic: '25' },
        { eventId: 'two', amountAtomic: '25' }
      ],
      afterAtomic: '150'
    }],
    ['two partial credits summing to the expected amount', {
      credits: [
        { eventId: 'one', amountAtomic: '10' },
        { eventId: 'two', amountAtomic: '15' }
      ]
    }],
    ['credit counted twice in the resulting balance', {
      afterAtomic: '150'
    }],
    ['inconsistent balance delta', { afterAtomic: '124' }],
    ['authentic wrong amount with consistent balance', {
      credits: [{ eventId: 'one', amountAtomic: '20' }],
      afterAtomic: '120'
    }],
    ['missing source row', { credits: [], afterAtomic: '100' }],
    ['wrong account for matching work', {
      credits: [{
        eventId: 'one', account: 'other-account', amountAtomic: '25'
      }]
    }],
    ['wrong asset for matching work', {
      credits: [{
        eventId: 'one', asset: 'other-asset', amountAtomic: '25'
      }]
    }],
    ['different opening balance despite correct delta', {
      beforeAtomic: '101', afterAtomic: '126'
    }],
    ['unrelated work does not satisfy the intent', {
      credits: [{
        eventId: 'one', workId: 'other-work', amountAtomic: '25'
      }]
    }]
  ]) {
    test(`authenticated contradiction quarantines ${name}`, async t => {
      const { options, observed } = await fixture(t, receiver);
      assert.equal(verifyDelivery(options.ledgerReceipt, observed).verdict,
        'weighs-against-claim');
      const result = await runDurable(options);
      assertQuarantined(options, result);
      const current = anchored(options, result);
      assert.equal(readAudit(current).events.at(-1).reason,
        'credit-contradiction');
      const retry = await runDurable(current);
      assert.equal(retry.blocked, true);
      assert.equal(retry.schemeCalls, 0);
      assert.equal(retry.head, result.head);
    });
  }

  test('invalid independent signature denies before reservation', async t => {
    const { options, observed } = await fixture(t);
    const ledgerReceipt = corruptSignature(options.ledgerReceipt);
    let authenticated = false;
    try {
      authenticated = verifyDelivery(ledgerReceipt, observed).verdict ===
        'weighs-against-claim';
    } catch {
      authenticated = false;
    }
    assert.equal(authenticated, false);
    const result = await runDurable({ ...options, ledgerReceipt });
    assertQuarantined(options, result);
    assert.equal(readAudit(anchored(options, result)).events.length, 2);
  });

  test('changed ledger bytes invalidate a previously authentic receipt',
    async t => {
      const { options, observed } = await fixture(t);
      withDatabase(options.owner.ledgerPath, db => {
        db.exec("UPDATE credits SET event_id='different-event'");
      });
      const actual = observeLedger(options.owner);
      assert.notEqual(actual.response.body, observed.response.body);
      const result = await runDurable({ ...options, observed });
      assertQuarantined(options, result);
      const denial = readAudit(anchored(options, result)).events.at(-1);
      assert.equal(denial.reason, 'ledger-receipt-denied');
      assert.equal(denial.observation, commitment(actual));
    });

  test('stale ledger pin and stale prior evidence are scoped', async t => {
    const first = await fixture(t);
    const second = await fixture(t);
    const expiry = first.options.owner.ledgerPin.expiresAt;
    const denied = await runDurable({
      ...first.options, clock: () => expiry
    });
    assertQuarantined(first.options, denied);

    const other = {
      ...second.options,
      ...configOf(first.options)
    };
    other.expectedHead = provision(other);
    const allowed = await runDurable(other);
    assert.equal(allowed.state, 'CREATED');
    assert.equal(allowed.schemeCalls, 1);
    assert.equal(readAudit(anchored(first.options, denied)).state,
      'QUARANTINED');

    const third = await fixture(t);
    const priorExpiry = third.options.owner.grant.prior.evidenceExpiresAt;
    const priorDenied = await runDurable({
      ...third.options, clock: () => priorExpiry
    });
    assertQuarantined(third.options, priorDenied);
  });

  test('owner binding covers independent pin, intent and ledger path',
    async t => {
      const { options } = await fixture(t);
      for (const change of [
        o => { o.intent.expectedAtomic = '26'; },
        o => { o.ledgerPin.jobId = 'different-job'; },
        o => { o.ledgerPin.workerId = signer().id; },
        o => { o.ledgerPin.receiptId = sha('unrelated-receipt'); },
        o => { o.grant.expiresAt += 1; },
        o => { o.ledgerPath += '.other'; }
      ]) {
        const owner = structuredClone(options.owner);
        change(owner);
        await assert.rejects(runDurable({ ...options, owner }));
      }
      assert.equal(readAudit(options).state, 'READY');
      assert.equal((await runDurable(options)).schemeCalls, 1);
    });

  test('a separately provisioned incorrect receipt pin cannot authorize',
    async t => {
      const { dir, options } = await fixture(t);
      const owner = structuredClone(options.owner);
      owner.ledgerPin.jobId = 'unrelated-ledger-job';
      const attempt = {
        ...options, owner, ...newAuthority(dir, 'wrong-pin')
      };
      attempt.expectedHead = provision(attempt);
      assertQuarantined(attempt, await runDurable(attempt));
    });

  test('native prior evidence verification remains mandatory', async t => {
    const { options } = await fixture(t);
    const evidence = structuredClone(options.evidence);
    evidence.receipt = corruptSignature(evidence.receipt);
    const result = await runDurable({ ...options, evidence });
    assertQuarantined(options, result);
    const events = readAudit(anchored(options, result)).events;
    assert.deepEqual(events.map(e => e.state),
      ['READY', 'RESERVED', 'QUARANTINED']);
    assert.equal(events.at(-1).reason, 'native-denial');
  });

  test('malformed own data fails without invoking agent getters', async t => {
    const { options } = await fixture(t);
    let invoked = false;
    const q = structuredClone(options.quote);
    Object.defineProperty(q, 'resource', {
      enumerable: true,
      get() {
        invoked = true;
        throw new Error('Getter must never run');
      }
    });
    const result = await runDurable({ ...options, quote: q });
    assertQuarantined(options, result);
    assert.equal(invoked, false);
  });

  test('strict amounts, paths and owner data fail closed', async t => {
    const { options } = await fixture(t);
    for (const value of [
      '0', '01', '1.0', '-1', '+1', '1\n', '1000000000000000000', 25
    ]) {
      const owner = structuredClone(options.owner);
      owner.intent.expectedAtomic = value;
      assert.throws(() => provision({ ...options, owner }));
    }
    const owner = structuredClone(options.owner);
    owner.intent.account = 'a'.repeat(129);
    assert.throws(() => provision({ ...options, owner }));
    assert.throws(() => provision({ ...options, path: 'relative.sqlite' }));
    assert.throws(() => provision({
      ...options, path: options.owner.ledgerPath
    }));
    assert.equal(readAudit(options).state, 'READY');
  });

  test('wrong key, missing head, stale head and nonexistent authority',
    async t => {
      const { options, dir } = await fixture(t);
      const missing = join(dir, 'not-provisioned.sqlite');
      await assert.rejects(runDurable({ ...options, path: missing }));
      assert.equal(existsSync(missing), false);
      await assert.rejects(runDurable({
        ...options, key: randomBytes(32)
      }));
      await assert.rejects(runDurable({
        ...options, expectedHead: undefined
      }));
      await assert.rejects(runDurable({
        ...options, expectedHead: sha('wrong-head')
      }));
      assert.throws(() => readAudit({
        ...options, expectedHead: undefined
      }));
      assert.throws(() => readAudit({ ...options, key: randomBytes(32) }));
      assert.equal(readAudit(options).state, 'READY');
    });

  test('DELETE-journal ledger remains locked through reservation and dispatch',
    async t => {
      const { options } = await fixture(t);
      let reservationChecked = false;
      let nativeChecked = false;

      function checkWriter() {
        const writer = new DatabaseSync(options.owner.ledgerPath, {
          timeout: 0
        });
        try {
          writer.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE');
          writer.exec("UPDATE balance_snapshot SET after_atomic='999'");
          assert.throws(() => writer.exec('COMMIT'), /locked|busy/i);
          writer.exec('ROLLBACK');
        } finally {
          writer.close();
        }
      }

      const Client = options.x402Client;
      class ObservingClient extends Client {
        async createPaymentPayload(...args) {
          checkWriter();
          nativeChecked = true;
          return super.createPaymentPayload(...args);
        }
      }

      const result = await runDurable({
        ...options,
        x402Client: ObservingClient,
        afterReserved() {
          const row = authorityRow(options);
          assert.equal(row.state, 'RESERVED');
          assert.equal(row.seq, 2);
          checkWriter();
          reservationChecked = true;
        }
      });
      assert.equal(reservationChecked, true);
      assert.equal(nativeChecked, true);
      assert.equal(result.state, 'CREATED');
      withDatabase(options.owner.ledgerPath, db => {
        db.exec("UPDATE balance_snapshot SET after_atomic='126'");
      });
    });

  test('WAL source is rejected without changing receiver journal mode',
    async t => {
      const { options } = await fixture(t);
      withDatabase(options.owner.ledgerPath, db => {
        assert.equal(db.prepare('PRAGMA journal_mode=WAL').get()
          .journal_mode, 'wal');
      });
      assertQuarantined(options, await runDurable(options));
      withDatabase(options.owner.ledgerPath, db => {
        assert.equal(db.prepare('PRAGMA journal_mode').get()
          .journal_mode, 'wal');
      }, true);
    });

  test('ambiguous balance and identity rows deny admission', async t => {
    for (const sql of [
      'INSERT INTO ledger_identity SELECT * FROM ledger_identity',
      'INSERT INTO balance_snapshot SELECT * FROM balance_snapshot'
    ]) {
      const { options } = await fixture(t);
      withDatabase(options.owner.ledgerPath, db => db.exec(sql));
      assertQuarantined(options, await runDurable(options));
    }
  });

  test('ciphertext, nonce, tag, previous digest and mutable state tampering',
    async t => {
      for (const field of ['ciphertext', 'nonce', 'tag', 'prev_digest',
        'state']) {
        const { options } = await fixture(t);
        withDatabase(options.path, db => {
          if (field === 'state') {
            db.exec("UPDATE operations SET state='CREATED'");
            return;
          }
          const row = db.prepare(
            `SELECT ${field} AS value FROM audit WHERE seq=1`
          ).get();
          const value = row.value;
          const altered = field === 'prev_digest'
            ? sha('changed-previous')
            : (value[0] === '0' ? '1' : '0') + value.slice(1);
          db.prepare(`UPDATE audit SET ${field}=? WHERE seq=1`).run(altered);
        });
        assert.throws(() => readAudit(options));
        await assert.rejects(runDurable(options));
      }
    });

  test('truncation and internally consistent rollback fail anchored readback',
    async t => {
      const { options } = await fixture(t);
      const initial = authorityRow(options);
      const result = await runDurable(options);
      const current = anchored(options, result);

      withDatabase(options.path, db => {
        db.exec('DELETE FROM audit WHERE seq=3');
      });
      assert.throws(() => readAudit(current));
      await assert.rejects(runDurable(current));

      withDatabase(options.path, db => {
        db.exec('BEGIN IMMEDIATE');
        db.exec('DELETE FROM audit WHERE seq>1');
        db.prepare(`
          UPDATE operations SET state=?,head=?,seq=? WHERE operation_id=?
        `).run(initial.state, initial.head, initial.seq, initial.operation_id);
        db.exec('COMMIT');
      });
      await assertFrozen(current, /Global credit claim mismatch/);
      assert.throws(() => inspect({
        ...options, expectedHead: undefined
      }), /Global credit claim mismatch/);
    });

  test('encrypted audit contains no plaintext event details', async t => {
    const { options } = await fixture(t);
    const result = await runDurable(options);
    const rows = withDatabase(options.path, db =>
      db.prepare('SELECT * FROM audit ORDER BY seq').all(), true);
    assert.equal(rows.length, 3);
    assert.equal(new Set(rows.map(row => row.nonce)).size, 3);
    for (const row of rows) {
      assert.match(row.nonce, /^[0-9a-f]{24}$/);
      assert.match(row.tag, /^[0-9a-f]{32}$/);
      assert.match(row.ciphertext, /^(?:[0-9a-f]{2})+$/);
      for (const text of [
        'credit-verified', 'synthetic-no-payment',
        options.ledgerReceipt.receiptId,
        options.owner.intent.account,
        commitment(options.evidence)
      ]) {
        assert.equal(JSON.stringify(row).includes(text), false);
      }
    }
    assert.equal(readAudit(anchored(options, result)).events.length, 3);
  });

  test('two competing native processes invoke the synthetic scheme once',
    { timeout: 60000 }, async t => {
      const f = await fixture(t);
      const files = workerInput(f);
      const results = await Promise.all([
        launch(files.input), launch(files.input)
      ]);
      assert.equal(results.filter(r => r.state === 'CREATED').length, 1);
      assert.equal(results.filter(r => r.stale).length, 1);
      assert.equal(results.reduce((n, r) => n + r.schemeCalls, 0), 1);
      assert.equal(readFileSync(files.marker, 'utf8'), '1\n');

      const winner = results.find(r => r.state === 'CREATED');
      const audit = readAudit(anchored(f.options, winner));
      assert.deepEqual(audit.events.map(e => e.state),
        ['READY', 'RESERVED', 'CREATED']);
      const restart = await launch(files.input);
      assert.equal(restart.stale, true);
      assert.equal(readFileSync(files.marker, 'utf8'), '1\n');
    });

  test('abrupt child exit after durable reservation permanently blocks replay',
    { timeout: 60000 }, async t => {
      const f = await fixture(t);
      const files = workerInput(f);
      const exited = await launch(files.input, 'crash');
      assert.equal(exited.code, 73);
      assert.equal(existsSync(files.marker), false);

      const row = authorityRow(f.options);
      assert.equal(row.state, 'RESERVED');
      assert.equal(row.seq, 2);
      const reservationHead = readFileSync(files.reservation, 'utf8');
      assert.equal(row.head, reservationHead);
      assert.notEqual(row.head, f.options.expectedHead);

      const stale = await launch(files.input);
      assert.equal(stale.stale, true);
      assert.equal(existsSync(files.marker), false);
      assert.throws(() => readAudit(f.options), /head mismatch/);

      const current = {
        ...f.options, expectedHead: reservationHead
      };
      const audit = readAudit(current);
      assert.deepEqual(audit.events.map(e => e.state),
        ['READY', 'RESERVED']);
      assert.equal(audit.events[1].schemeCalls, 0);
      assert.equal(inspect(current).storedState, 'RESERVED');
      assert.equal(inspect(current).state, 'UNKNOWN');

      const input = JSON.parse(readFileSync(files.input, 'utf8'));
      input.expectedHead = reservationHead;
      const restartInput = join(f.dir, 'restart.json');
      writeFileSync(restartInput, JSON.stringify(input), {
        flag: 'wx', mode: 0o600
      });
      const restart = await launch(restartInput);
      assert.equal(restart.state, 'UNKNOWN');
      assert.equal(restart.blocked, true);
      assert.equal(restart.schemeCalls, 0);
      assert.equal(restart.head, reservationHead);
      assert.equal(existsSync(files.marker), false);
      assert.equal(authorityRow(f.options).state, 'RESERVED');

      // The crashed reader released its SQLite lock.
      withDatabase(f.options.owner.ledgerPath, db => {
        db.exec("UPDATE balance_snapshot SET after_atomic='126'");
      });
    });

  test('bootstrap is explicit, exclusive and never repairs partial stores',
    async t => {
      const { dir, options } = await fixture(t);
      const config = {
        path: join(dir, 'empty-authority.sqlite'),
        anchorPath: join(dir, 'empty-anchor.sqlite'),
        authorityId: 'fresh-' + randomUUID(),
        generation: 7
      };
      const attempt = { ...options, ...config };
      assert.throws(() => provision(attempt));
      assert.throws(() => inspect(attempt));
      assert.throws(() => readAudit(attempt));
      await assert.rejects(runDurable(attempt));
      assert.equal(existsSync(config.path), false);
      assert.equal(existsSync(config.anchorPath), false);

      writeFileSync(config.anchorPath, 'partial', { flag: 'wx' });
      assert.throws(() => initializeAuthority(config));
      assert.equal(existsSync(config.path), false);
      assert.equal(readFileSync(config.anchorPath, 'utf8'), 'partial');
      rmSync(config.anchorPath);
      writeFileSync(config.path, 'partial', { flag: 'wx' });
      assert.throws(() => initializeAuthority(config));
      assert.equal(existsSync(config.anchorPath), false);
      assert.equal(readFileSync(config.path, 'utf8'), 'partial');
      rmSync(config.path);

      initializeAuthority(config);
      assert.throws(() => initializeAuthority(config));
      assert.equal(anchorRow(config).state, 'STABLE');
      assert.equal(anchorRow(config).generation, 7);
      assert.throws(() => initializeAuthority({
        ...config, path: config.anchorPath
      }));
      for (const name of ['anchorPath', 'authorityId', 'generation']) {
        const incomplete = { ...options };
        delete incomplete[name];
        assert.throws(() => provision(incomplete));
        assert.throws(() => inspect(incomplete));
        assert.throws(() => readAudit(incomplete));
        await assert.rejects(runDurable(incomplete));
      }
    });

  test('anchor identity, generation, aliases and missing files fail closed',
    async t => {
      const { dir, options } = await fixture(t);
      for (const change of [
        { authorityId: 'other-authority' },
        { generation: 2 },
        { anchorPath: options.path },
        { anchorPath: options.owner.ledgerPath },
        { anchorPath: 'relative.sqlite' },
        { anchorPath: newAuthority(dir, 'other').anchorPath }
      ]) {
        await assertFrozen({ ...options, ...change });
      }
      const alias = join(dir, 'authority-alias.sqlite');
      linkSync(options.path, alias);
      await assertFrozen({ ...options, anchorPath: alias });
      assert.equal(readAudit(options).state, 'READY');
      rmSync(options.anchorPath);
      await assertFrozen(options);
      assert.equal(existsSync(options.anchorPath), false);
      assert.throws(() => initializeAuthority(configOf(options)));
      assert.equal(existsSync(options.anchorPath), false);
    });

  test('authority-only rollback cannot reuse A credit through unchanged B',
    { timeout: 60000 }, async t => {
      const a = await fixture(t);
      const b = secondGrant(a);
      const first = workerInput(a, 'a');
      const second = workerInput(b, 'b');
      const beforeA = readFileSync(a.options.path);
      const receiver = readFileSync(a.options.owner.ledgerPath);
      const bHead = b.options.expectedHead;
      const priorRoot = anchorRow(a.options).global_root;
      const created = await launch(first.input);
      assert.equal(created.state, 'CREATED');
      assert.equal(created.schemeCalls, 1);
      const retainedA = anchored(a.options, created);
      assert.equal(readAudit(retainedA).state, 'CREATED');
      assert.equal(readAudit(b.options).head, bHead);
      assert.equal(readFileSync(first.marker, 'utf8'), '1\n');
      const external = anchorRow(a.options);
      assert.equal(external.state, 'STABLE');
      assert.notEqual(external.global_root, priorRoot);

      // Restore only the authority, including its pre-A empty claims table.
      writeFileSync(a.options.path, beforeA);
      assert.deepEqual(anchorRow(a.options), external);
      assert.deepEqual(readFileSync(a.options.owner.ledgerPath), receiver);
      assert.equal(authorityRow(b.options).head, bHead);
      assert.equal(authorityRow(b.options).state, 'READY');
      assert.notEqual(authorityRow(a.options).head, retainedA.expectedHead);

      // B must fail independently, before anybody asks about A.
      const denied = await launch(second.input, 'expect-global-denial');
      assert.equal(denied.globalDenied, true);
      assert.equal(readFileSync(first.marker, 'utf8'), '1\n');
      await assertFrozen(b.options, /Global authority root mismatch/);
      await assertFrozen(retainedA, /Global authority root mismatch/);
      assert.deepEqual(anchorRow(a.options), external);
    });

  for (const [name, sql] of [
    ['deleted claim', `
      DROP TRIGGER credit_claims_no_delete;
      DELETE FROM credit_claims;
      CREATE TRIGGER credit_claims_no_delete
        BEFORE DELETE ON credit_claims
        BEGIN SELECT RAISE(ABORT, 'Immutable credit claim'); END;
    `],
    ['altered claim', `
      DROP TRIGGER credit_claims_no_update;
      UPDATE credit_claims SET source_event='sha256:' || lower(hex(randomblob(32)));
      CREATE TRIGGER credit_claims_no_update
        BEFORE UPDATE ON credit_claims
        BEGIN SELECT RAISE(ABORT, 'Immutable credit claim'); END;
    `],
    ['added authority table', 'CREATE TABLE unanchored(value TEXT) STRICT'],
    ['removed immutable trigger', 'DROP TRIGGER credit_claims_no_update'],
    ['changed identity', 'UPDATE authority_identity SET generation=2'],
    ['schema version drift', 'PRAGMA user_version=2'],
    ['oversized binding', `
      UPDATE operations SET binding=hex(zeroblob(65536)) WHERE state='CREATED'
    `]
  ]) {
    test(`unrelated READY operation rejects ${name}`, async t => {
      const a = await fixture(t);
      const b = secondGrant(a);
      assert.equal((await runDurable(a.options)).state, 'CREATED');
      const external = anchorRow(a.options);
      withDatabase(a.options.path, db => db.exec(sql));
      await assertFrozen(b.options);
      assert.deepEqual(anchorRow(a.options), external);
    });
  }

  test('stale stable owner root and malformed anchor schema deny all calls',
    async t => {
      const a = await fixture(t);
      const old = anchorRow(a.options);
      const b = secondGrant(a);
      const current = anchorRow(a.options);
      assert.notEqual(current.global_root, old.global_root);
      withDatabase(a.options.anchorPath, db => {
        db.prepare('UPDATE owner_anchor SET global_root=?')
          .run(old.global_root);
      });
      await assertFrozen(b.options, /Global authority root mismatch/);
      withDatabase(a.options.anchorPath, db => {
        db.prepare('UPDATE owner_anchor SET global_root=?')
          .run(current.global_root);
        db.exec('CREATE TABLE unexpected(value TEXT)');
      });
      await assertFrozen(a.options, /schema mismatch/);
    });

  for (const point of ['pending', 'committed']) {
    test(`child dies at admission ${point}, permanently freezing both grants`,
      { timeout: 60000 }, async t => {
        const a = await fixture(t);
        const b = secondGrant(a);
        const files = workerInput(a, 'crashing');
        const other = workerInput(b, 'other');
        const prior = anchorRow(a.options);
        const killed = await launch(files.input, `crash-admission-${point}`);
        assert.equal(killed.code, 73);
        assert.equal(existsSync(files.marker), false);
        const pending = anchorRow(a.options);
        assert.equal(pending.state, 'PENDING');
        assert.equal(pending.global_root, prior.global_root);
        assert.equal(pending.prev_root, prior.global_root);
        assert.notEqual(pending.next_root, pending.prev_root);
        assert.match(pending.transition_id, /^[0-9a-f]{64}$/);
        // Open writable once to allow SQLite's own hot-journal rollback.
        withDatabase(a.options.path, db => {
          db.exec('BEGIN IMMEDIATE; COMMIT');
        });
        assert.equal(authorityRow(a.options).state,
          point === 'pending' ? 'READY' : 'RESERVED');
        await assertFrozen(a.options, /PENDING/);
        await assertFrozen(b.options, /PENDING/);
        const retry = await launch(other.input, 'expect-global-denial');
        assert.equal(retry.globalDenied, true);
        assert.equal(existsSync(files.marker), false);
        assert.deepEqual(anchorRow(a.options), pending);
        assert.throws(() => initializeAuthority(configOf(a.options)));
      });
  }

  test('child loss after native creation leaves a consumed stable reservation',
    { timeout: 60000 }, async t => {
      const a = await fixture(t);
      const files = workerInput(a);
      const killed = await launch(files.input, 'crash-dispatch-after-native');
      assert.equal(killed.code, 73);
      assert.equal(readFileSync(files.marker, 'utf8'), '1\n');
      assert.equal(anchorRow(a.options).state, 'STABLE');
      const row = authorityRow(a.options);
      assert.equal(row.state, 'RESERVED');
      const restart = await launch(files.input);
      assert.equal(restart.stale, true);
      const current = anchored(a.options, row);
      const blocked = await runDurable(current);
      assert.equal(blocked.state, 'UNKNOWN');
      assert.equal(blocked.blocked, true);
      assert.equal(blocked.schemeCalls, 0);
      assert.equal(readFileSync(files.marker, 'utf8'), '1\n');
    });

  for (const sameCredit of [true, false]) {
    test(`competing grants with ${sameCredit ? 'same' : 'distinct'} credits`,
      { timeout: 60000 }, async t => {
        const a = await fixture(t);
        let b;
        if (sameCredit) {
          b = secondGrant(a);
        } else {
          const other = await fixture(t, {
            credits: [{ eventId: 'distinct-event', amountAtomic: '25' }]
          });
          const options = { ...other.options, ...configOf(a.options) };
          options.expectedHead = provision(options);
          b = { ...other, dir: a.dir, options };
        }
        const first = workerInput(a, 'first');
        const second = workerInput(b, 'second');
        const results = await Promise.all([
          launch(first.input), launch(second.input)
        ]);
        const expected = sameCredit ? 1 : 2;
        assert.equal(results.filter(r => r.state === 'CREATED').length,
          expected);
        assert.equal(results.filter(r => r.state === 'QUARANTINED').length,
          2 - expected);
        assert.equal(readFileSync(first.marker, 'utf8'), '1\n'.repeat(expected));
        assert.equal(anchorRow(a.options).state, 'STABLE');
        for (const [index, f] of [a, b].entries()) {
          const audit = readAudit(anchored(f.options, results[index]));
          assert.equal(audit.state, results[index].state);
          if (audit.state === 'QUARANTINED') {
            assert.equal(audit.events.at(-1).reason, 'credit-already-reserved');
          }
        }
      });
  }

  test('post-reservation anchor loss throws before SDK dispatch', async t => {
    const { options } = await fixture(t);
    let invoked = false;
    class ObservedClient extends options.x402Client {
      async createPaymentPayload(...args) {
        invoked = true;
        return super.createPaymentPayload(...args);
      }
    }
    await assert.rejects(runDurable({
      ...options,
      x402Client: ObservedClient,
      afterReserved() {
        rmSync(options.anchorPath);
      }
    }));
    assert.equal(invoked, false);
    assert.equal(authorityRow(options).state, 'RESERVED');
    assert.equal(existsSync(options.anchorPath), false);
  });
}
