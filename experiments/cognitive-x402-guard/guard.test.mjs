// guard.test.mjs
// Node 24+: node --test guard.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createGuard, commitment, openAudit } from './guard.mjs';
import {
  loadSDK, trustedFixture, quote, ownerGrant, baseline
} from './demo.mjs';

const x402Client = await loadSDK();
const fixture = trustedFixture();
const NOW = 1_800_000_000_000;
const clone = structuredClone;
let serial = 0;

function setup({ modify = () => {}, clock = () => NOW } = {}) {
  const grant = ownerGrant(fixture, `test-${++serial}`, NOW);
  modify(grant);
  const key = randomBytes(32);
  const guard = createGuard({ x402Client, grant, key, clock });
  return { guard, grant, key, evidence: clone(fixture), q: quote() };
}

async function denied({ guard, q, evidence }) {
  await assert.rejects(guard.createPaymentPayload(q, evidence));
  assert.equal(guard.inspect().state, 'QUARANTINED');
  assert.equal(guard.inspect().schemeCalls, 0);
  await assert.rejects(guard.createPaymentPayload(quote(), clone(fixture)));
  assert.equal(guard.inspect().schemeCalls, 0);
}

test('actual SDK baseline accepts manipulated synthetic amount', async () => {
  const q = quote();
  q.accepts[0].amount = '8';
  const result = await baseline(x402Client, q);
  assert.equal(result.calls, 1);
  assert.equal(result.pass, true);
});

test('exact owner grant reaches actual native scheme once', async () => {
  const { guard, q, evidence, grant } = setup();
  const pending = guard.createPaymentPayload(q, evidence);

  // Caller mutation cannot change the already captured inputs.
  q.accepts[0].amount = '99';
  evidence.observed.response.body = 'changed';
  grant.paymentRequired.accepts[0].payTo = 'changed';
  grant.prior.criterion.expectedCurrency = 'EUR';

  const payload = await pending;
  assert.equal(payload.payload.synthetic, 'NO_PAYMENT');
  assert.deepEqual(payload.accepted, quote().accepts[0]);
  assert.deepEqual(payload.resource, quote().resource);
  assert.ok(Object.isFrozen(payload));
  assert.ok(Object.isFrozen(payload.accepted.extra));
  assert.equal(guard.inspect().state, 'CREATED');
  assert.equal(guard.inspect().schemeCalls, 1);
  await assert.rejects(guard.createPaymentPayload(quote(), fixture), /blocked/);
  assert.equal(guard.inspect().schemeCalls, 1);
});

const quoteChanges = {
  amount: q => { q.accepts[0].amount = '8'; },
  payTo: q => { q.accepts[0].payTo = 'other'; },
  network: q => { q.accepts[0].network = 'synthetic:other'; },
  asset: q => { q.accepts[0].asset = 'other'; },
  scheme: q => { q.accepts[0].scheme = 'other'; },
  resource: q => { q.resource.url += '?other'; },
  description: q => { q.resource.description = 'other'; },
  timeout: q => { q.accepts[0].maxTimeoutSeconds = 31; },
  extra: q => { q.accepts[0].extra.untrusted = true; },
  extension: q => { q.extensions = { untrusted: {} }; },
  emptyExtension: q => { q.extensions = {}; },
  unknown: q => { q.untrusted = true; },
  secondRequirement: q => { q.accepts.push(clone(q.accepts[0])); },
  version: q => { q.x402Version = 1; }
};

for (const [name, change] of Object.entries(quoteChanges)) {
  test(`quote change quarantines operation: ${name}`, async () => {
    const s = setup();
    change(s.q);
    await denied(s);
  });
}

test('supported manipulated amount hits native abort hook', async () => {
  const { guard, q, evidence } = setup();
  q.accepts[0].amount = '8';
  await assert.rejects(
    guard.createPaymentPayload(q, evidence),
    /Payment creation aborted/
  );
  assert.equal(guard.inspect().schemeCalls, 0);
});

const evidenceChanges = {
  receiptId: e => { e.receipt.receiptId = commitment('different'); },
  requester: e => { e.receipt.agentA.id = e.receipt.agentB.id; },
  worker: e => { e.receipt.agentB.id = e.receipt.agentA.id; },
  job: e => { e.receipt.jobId += '-different'; },
  signature: e => {
    const sig = e.receipt.signatures.agentB;
    e.receipt.signatures.agentB = (sig[0] === 'A' ? 'B' : 'A') + sig.slice(1);
  },
  missingBuyer: e => { delete e.receipt.signatures.agentA; },
  requestBytes: e => { e.observed.request.body += ' '; },
  responseBytes: e => { e.observed.response.body += ' '; },
  unboundHost: e => {
    e.observed.request.url = e.observed.request.url.replace(
      /^https:\/\/[^/]+/, 'https://different.invalid'
    );
  },
  responseStatus: e => {
    e.observed.response.status = e.observed.response.status === 200 ? 201 : 200;
  },
  unknownEvidence: e => { e.authorized = true; },
  malformedObservation: e => { e.observed.response.status = 1.5; }
};

for (const [name, change] of Object.entries(evidenceChanges)) {
  test(`evidence rejected: ${name}`, async () => {
    const s = setup();
    change(s.evidence);
    await denied(s);
  });
}

for (const [name, modify] of Object.entries({
  criterion: g => { g.prior.criterion.expectedTicker = 'OTHER'; },
  currency: g => { g.prior.criterion.expectedCurrency = 'EUR'; },
  receiptPin: g => { g.prior.receiptId = commitment('another-receipt'); },
  requesterPin: g => { g.prior.requesterId = 'other-requester'; },
  workerPin: g => { g.prior.workerId = 'other-worker'; },
  jobPin: g => { g.prior.jobId = 'other-job'; },
  observationPin: g => { g.prior.observedDigest = commitment('other'); },
  expiredGrant: g => { g.expiresAt = NOW; },
  expiredEvidence: g => { g.prior.evidenceExpiresAt = NOW; }
})) {
  test(`independent owner constraint: ${name}`, async () => {
    await denied(setup({ modify }));
  });
}

test('valid evidence cannot manufacture missing authority', () => {
  assert.throws(() => createGuard({ x402Client, key: randomBytes(32) }));
  assert.throws(() => createGuard({
    x402Client, key: randomBytes(32), grant: fixture
  }));
});

test('duplicate operation ID cannot create a second guard', () => {
  const { grant } = setup();
  assert.throws(() => createGuard({
    x402Client, grant: clone(grant), key: randomBytes(32)
  }), /already issued/);
});

test('grant must bind exactly the selected requirement', () => {
  assert.throws(() => setup({
    modify: g => { g.selectedRequirements.amount = '8'; }
  }));
});

test('authority expires inside actual native before hook', async () => {
  let reads = 0;
  const s = setup({ clock: () => ++reads === 1 ? NOW : NOW + 120000 });
  await denied(s);
  assert.ok(reads >= 2);
});

test('expiry immediately before synchronous reservation', async () => {
  let reads = 0;
  const s = setup({ clock: () => ++reads < 3 ? NOW : NOW + 120000 });
  await denied(s);
  assert.equal(reads, 3);
});

test('concurrent attempts permit at most one scheme invocation', async () => {
  const { guard, q, evidence } = setup();
  const results = await Promise.allSettled([
    guard.createPaymentPayload(q, evidence),
    guard.createPaymentPayload(q, evidence)
  ]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  assert.equal(guard.inspect().schemeCalls, 1);
});

test('reentrant attempt from trusted clock is blocked', async () => {
  let guard;
  let nested;
  const s = setup({
    clock() {
      if (!nested) {
        nested = assert.rejects(
          guard.createPaymentPayload(quote(), fixture), /blocked/
        );
      }
      return NOW;
    }
  });
  guard = s.guard;
  await guard.createPaymentPayload(s.q, s.evidence);
  await nested;
  assert.equal(guard.inspect().schemeCalls, 1);
});

test('native response loss leaves UNKNOWN and prevents retry', async () => {
  const { guard, q, evidence } = setup();
  await guard.createPaymentPayload(q, evidence);
  await guard.handlePaymentResponse(false).catch(error => {
    assert.match(error.message, /unknown/);
  });
  assert.equal(guard.inspect().responseHookSeen, true);
  assert.equal(guard.inspect().state, 'UNKNOWN');
  await assert.rejects(guard.createPaymentPayload(q, evidence), /blocked/);
  await assert.rejects(guard.handlePaymentResponse(true), /blocked/);
  assert.equal(guard.inspect().schemeCalls, 1);
});

test('observed response is terminal, without asserting settlement', async () => {
  const { guard, q, evidence } = setup();
  await guard.createPaymentPayload(q, evidence);
  await guard.handlePaymentResponse(true);
  assert.equal(guard.inspect().responseHookSeen, true);
  assert.equal(guard.inspect().state, 'OBSERVED');
  await assert.rejects(guard.createPaymentPayload(q, evidence), /blocked/);
});

test('strict snapshot rejects unsafe or oversized JSON', () => {
  let accessed = false;
  const accessor = Object.defineProperty({}, 'value', {
    enumerable: true,
    get() { accessed = true; return 1; }
  });
  const cyclic = {};
  cyclic.self = cyclic;
  let deep = {};
  for (let i = 0; i < 20; i++) deep = { child: deep };

  for (const value of [
    accessor, cyclic, deep, new Date(), new Proxy({}, {}),
    Object.create({ inherited: true }), Array(2),
    { [Symbol('hidden')]: 1 },
    Object.defineProperty({}, 'hidden', { value: 1 }),
    JSON.parse('{"__proto__":{}}'),
    1.5, -0, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1,
    undefined, 1n, '\ud800', 'x'.repeat(65537),
    Array(257).fill(0),
    Array.from({ length: 256 }, () => Array(10).fill(0)),
    Array(5).fill('x'.repeat(60000))
  ]) {
    assert.throws(() => commitment(value));
  }
  assert.equal(accessed, false);
  assert.equal(commitment({ b: 1, a: 2 }), commitment({ a: 2, b: 1 }));
});

test('accessor in quote is denied without invocation', async () => {
  const s = setup();
  let accessed = false;
  Object.defineProperty(s.q.accepts[0], 'amount', {
    enumerable: true,
    get() { accessed = true; return '7'; }
  });
  await denied(s);
  assert.equal(accessed, false);
});

test('encrypted journal verifies against an independently retained head', async () => {
  const { guard, q, evidence, key, grant } = setup();
  const savedKey = Buffer.from(key);
  key.fill(0); // The journal owns a private copy.
  await guard.createPaymentPayload(q, evidence);
  await guard.handlePaymentResponse(false).catch(() => {});
  const { records, head } = guard.exportAudit();
  const trustedHead = head;
  const open = (r = records, k = savedKey, scope = grant.scope) =>
    openAudit({ key: k, records: r, scope, expectedHead: trustedHead });

  const events = open();
  assert.deepEqual(events.map(e => e.event), [
    'attempt', 'reserve', 'synthetic-result', 'unknown'
  ]);
  assert.equal(events.at(-1).state, 'UNKNOWN');
  assert.equal(events[0].quote, commitment(q));
  assert.equal(events[0].evidence, commitment(evidence));
  assert.equal(events[0].observation, commitment(evidence.observed));
  assert.equal(events[0].grant, commitment(grant));
  assert.equal(new Set(records.map(r => r.nonce)).size, records.length);

  const wire = JSON.stringify(records);
  for (const secret of [
    grant.scope, grant.operationId, evidence.receipt.agentA.id,
    evidence.receipt.receiptId, evidence.observed.response.body,
    'synthetic-payee', 'authorization-denied', 'response-uncertain',
    'UNKNOWN', commitment(evidence)
  ]) {
    assert.equal(wire.includes(secret), false);
  }

  assert.throws(() => open(records, randomBytes(32)));
  assert.throws(() => open(records, savedKey, 'different-scope'));
  assert.throws(() => open(records.slice(0, -1)));
  assert.throws(() => open([]));
  assert.throws(() => open([...records].reverse()));

  for (const field of ['nonce', 'ciphertext', 'tag', 'prev', 'scope']) {
    const altered = clone(records);
    const original = altered[0][field];
    altered[0][field] = (original[0] === '0' ? '1' : '0') + original.slice(1);
    assert.throws(() => open(altered));
  }

  const alteredSeq = clone(records);
  alteredSeq[0].seq++;
  assert.throws(() => open(alteredSeq));

  records[0].ciphertext = '00';
  assert.equal(open(guard.exportAudit().records).length, 4);
  assert.ok(Object.isFrozen(guard.inspect()));
  assert.ok(Object.isFrozen(events[0]));
});

test('quarantine journal contains encrypted denial', async () => {
  const s = setup();
  s.q.accepts[0].amount = '8';
  await denied(s);
  const { records, head } = s.guard.exportAudit();
  const events = openAudit({
    key: s.key, scope: s.grant.scope, records, expectedHead: head
  });
  assert.equal(events.at(-1).event, 'denial');
  assert.equal(events.at(-1).state, 'QUARANTINED');
  assert.equal(events.at(-1).quote, commitment(s.q));
  assert.equal(events.at(-1).expectedQuote, commitment(quote()));
});

test('invalid audit key fails before any operation', () => {
  const grant = ownerGrant(fixture, `test-${++serial}`, NOW);
  assert.throws(() => createGuard({
    x402Client, grant, key: randomBytes(31)
  }), /audit key/);
});

test('owner may authorize a distinct synthetic quote without accepting changes', async () => {
  const s = setup({ modify(g) {
    g.paymentRequired.resource.url = 'https://team.synthetic.invalid/other';
    g.paymentRequired.resource.description = 'Another synthetic task';
    Object.assign(g.paymentRequired.accepts[0], {
      amount: '31', asset: 'synthetic-other-asset',
      payTo: 'synthetic-other-payee', maxTimeoutSeconds: 20
    });
    g.selectedRequirements = clone(g.paymentRequired.accepts[0]);
  } });
  const approved = clone(s.grant.paymentRequired);
  const result = await s.guard.createPaymentPayload(approved, s.evidence);
  assert.deepEqual(result.accepted, approved.accepts[0]);
  assert.deepEqual(result.resource, approved.resource);
  assert.equal(s.guard.inspect().schemeCalls, 1);
});

test('grant expires after reservation but before synthetic scheme call', async () => {
  let reads = 0;
  const s = setup({ clock: () => ++reads < 4 ? NOW : NOW + 120000 });
  await assert.rejects(s.guard.createPaymentPayload(s.q, s.evidence), /unknown/);
  assert.equal(s.guard.inspect().state, 'UNKNOWN');
  assert.equal(s.guard.inspect().schemeCalls, 0);
  assert.equal(reads, 4);
});

test('undefined incoming extension is not normalized as SDK output', async () => {
  const s = setup();
  s.q.extensions = undefined;
  await denied(s);
});

test('owner quote validation rejects non-synthetic resources and malformed atomic quantities', () => {
  const invalid = [
    q => { q.resource.url = 'https://synthetic.invalid:443/report'; },
    q => { q.resource.url = 'https://synthetic.invalid.evil.example/report'; },
    q => { q.resource.url = 'https://synthetic.invalid/report#'; },
    q => { q.resource.url = 'https://person@synthetic.invalid/report'; },
    q => { q.resource.url = 'http://synthetic.invalid/report'; },
    q => { q.accepts[0].amount = '031'; },
    q => { q.accepts[0].amount = '0'; },
    q => { q.accepts[0].amount = '31\n'; },
    q => { q.accepts[0].payTo = 'synthetic-payee\n'; },
    q => { q.accepts[0].maxTimeoutSeconds = 301; }
  ];
  for (const modify of invalid) {
    assert.throws(() => setup({ modify(g) {
      modify(g.paymentRequired);
      g.selectedRequirements = clone(g.paymentRequired.accepts[0]);
    } }));
  }
});

test('native late after-hook mutation cannot release a synthetic payload', async () => {
  let callbackSeen = false;
  class LateMutation extends x402Client {
    onAfterPaymentCreation(hook) {
      super.onAfterPaymentCreation(hook);
      super.onAfterPaymentCreation(async ctx => {
        callbackSeen = true;
        ctx.paymentPayload.payload.synthetic = 'UNEXPECTED';
      });
      return this;
    }
  }
  const grant = ownerGrant(fixture, 'late-mutation-' + ++serial, NOW);
  const guard = createGuard({ x402Client: LateMutation, grant,
    key: randomBytes(32), clock: () => NOW });
  await assert.rejects(guard.createPaymentPayload(quote(), fixture), /unknown/);
  assert.equal(callbackSeen, true);
  assert.equal(guard.inspect().state, 'UNKNOWN');
  assert.equal(guard.inspect().schemeCalls, 1);
  await assert.rejects(guard.createPaymentPayload(quote(), fixture), /blocked/);
});

