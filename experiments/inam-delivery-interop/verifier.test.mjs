import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { verifyDelivery, checkAcceptance } from './verifier.mjs';

const fixturePath = new URL('./vectors.json', import.meta.url);
assert.ok(statSync(fixturePath).size <= 131072, 'Fixture exceeds 128 KiB');
const fixture = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(fixturePath)));
assert.equal(fixture.suite, 'inam-delivery-receipt-v0.1');
assert.deepEqual(fixture.cases.map(item => item.id), [
  'VALID-COUNTERSIGNED', 'HASH-MISMATCH', 'SELLER-ONLY-DRAFT'
]);
const [valid, mismatch, draft] = fixture.cases.map(item => item.receipt);
const observed = fixture.observed;
const usd = { kind: 'report-fields-v1', expectedCurrency: 'USD', expectedTicker: 'ACME' };
const cad = { ...usd, expectedCurrency: 'CAD' };
const clone = structuredClone;

const outcomes = [
  ['weighs-against-claim', []],
  ['not-these-bytes', ['outputHashMatchesObserved']],
  ['decides-nothing', ['buyerSignature']]
];

for (const [index, item] of fixture.cases.entries()) {
  test('published vector ' + item.id, () => {
    const [verdict, failedChecks] = outcomes[index];
    assert.equal(item.expected.verdict, verdict);
    assert.deepEqual(item.expected.failedChecks, failedChecks);
    const result = verifyDelivery(item.receipt, observed);
    assert.equal(result.verdict, verdict);
    assert.deepEqual(result.failedChecks, failedChecks);
  });
}

test('same evidence, different trusted local criteria', () => {
  const before = verifyDelivery(valid, observed);
  assert.deepEqual(Object.values(before.checks), [true, true, true, true, true]);
  assert.equal(checkAcceptance(valid, observed, usd), 'satisfied');
  assert.equal(checkAcceptance(valid, observed, cad), 'rejected');
  assert.equal(checkAcceptance(valid, observed, { ...usd, expectedTicker: 'OTHER' }), 'rejected');
  assert.deepEqual(verifyDelivery(valid, observed), before);
});

test('no inferred acceptance or settlement from signatures', () => {
  const result = verifyDelivery(valid, observed);
  assert.deepEqual(Object.keys(result).sort(), ['checks', 'failedChecks', 'verdict']);
  assert.deepEqual(Object.keys(result.checks), [
    'receiptId', 'sellerSignature', 'buyerSignature', 'specHashMatchesObserved', 'outputHashMatchesObserved'
  ]);
  assert.equal(checkAcceptance(valid, observed), 'not-measured');
  for (const criterion of [null, {}, { ...usd, kind: 'quality' }, { ...usd, expectedTicker: null },
    { ...usd, expectedCurrency: 'usd' }, { ...usd, settlement: true }, { kind: 'report-fields-v1', expectedCurrency: 'USD' }]) {
    assert.equal(checkAcceptance(valid, observed, criterion), 'not-measured');
  }
});

test('valid signatures cannot override a hash mismatch', () => {
  const result = verifyDelivery(mismatch, observed);
  assert.equal(result.checks.sellerSignature, true);
  assert.equal(result.checks.buyerSignature, true);
  assert.equal(result.checks.outputHashMatchesObserved, false);
  assert.equal(checkAcceptance(mismatch, observed, usd), 'not-measured');
});

test('absent buyer signature decides nothing, including on a finalized receipt', () => {
  const receipt = clone(valid);
  delete receipt.signatures.agentA;
  for (const item of [receipt, draft]) {
    assert.equal(verifyDelivery(item, observed).verdict, 'decides-nothing');
    assert.equal(checkAcceptance(item, observed, usd), 'not-measured');
  }
});

test('malformed or incorrect signatures fail closed', () => {
  for (const party of ['agentA', 'agentB']) {
    const bytes = Buffer.from(valid.signatures[party], 'base64');
    bytes[0] ^= 1;
    for (const bad of [null, 0, [], {}, '', '!!!', 'A'.repeat(88), 'A'.repeat(89), valid.signatures[party] + '\n']) {
      const receipt = clone(valid);
      receipt.signatures[party] = bad;
      assert.deepEqual(verifyDelivery(receipt, observed), {
        verdict: 'invalid', failedChecks: ['malformedInput'], checks: null
      });
      assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
    }
    const changed = clone(valid);
    changed.signatures[party] = bytes.toString('base64');
    const result = verifyDelivery(changed, observed);
    const failed = party === 'agentA' ? 'buyerSignature' : 'sellerSignature';
    assert.equal(result.verdict, 'invalid');
    assert.deepEqual(result.failedChecks, [failed]);
    assert.equal(result.checks[failed], false);
    assert.equal(checkAcceptance(changed, observed, usd), 'not-measured');
  }
  const receipt = clone(valid);
  delete receipt.signatures.agentB;
  assert.equal(verifyDelivery(receipt, observed).verdict, 'invalid');
});

test('incorrect receipt ID and modified signed content are invalid', () => {
  const receipt = clone(valid);
  receipt.receiptId = 'sha256:' + '0'.repeat(64);
  const result = verifyDelivery(receipt, observed);
  assert.equal(result.verdict, 'invalid');
  assert.equal(result.checks.receiptId, false);
  const changed = clone(valid);
  changed.jobId += '-changed';
  const checks = verifyDelivery(changed, observed).checks;
  assert.equal(checks.receiptId, false);
  assert.equal(checks.sellerSignature, false);
  assert.equal(checks.buyerSignature, false);
});

test('unsigned metadata and object insertion order do not establish evidence', () => {
  const receipt = Object.fromEntries(Object.entries(clone(valid)).reverse());
  receipt.task = Object.fromEntries(Object.entries(receipt.task).reverse());
  receipt.status = 'draft';
  receipt.visibility = 'private';
  receipt.dispute.status = 'open';
  assert.deepEqual(verifyDelivery(receipt, observed), verifyDelivery(valid, observed));
});

test('modified request or response bytes are distinguished from invalid signatures', () => {
  for (const [part, field, suffix, failed] of [
    ['request', 'body', ' ', 'specHashMatchesObserved'],
    ['request', 'method', 'X', 'specHashMatchesObserved'],
    ['request', 'url', '&extra=1', 'specHashMatchesObserved'],
    ['response', 'body', '\n', 'outputHashMatchesObserved']
  ]) {
    const input = clone(observed);
    input[part][field] += suffix;
    const result = verifyDelivery(valid, input);
    assert.equal(result.verdict, 'not-these-bytes');
    assert.deepEqual(result.failedChecks, [failed]);
    assert.equal(result.checks.sellerSignature && result.checks.buyerSignature, true);
    assert.equal(checkAcceptance(valid, input, usd), 'not-measured');
  }
});

test('empty bodies are observed bytes, not malformed inputs', () => {
  for (const [part, failed] of [['request', 'specHashMatchesObserved'], ['response', 'outputHashMatchesObserved']]) {
    const input = clone(observed);
    assert.notEqual(input[part].body, '');
    input[part].body = '';
    const result = verifyDelivery(valid, input);
    assert.equal(result.verdict, 'not-these-bytes');
    assert.deepEqual(result.failedChecks, [failed]);
    assert.equal(checkAcceptance(valid, input, usd), 'not-measured');
  }
});

test('URL authority and HTTP status are outside the byte commitments', () => {
  const baseline = verifyDelivery(valid, observed);
  const input = clone(observed);
  input.request.url = input.request.url.replace(/^https:\/\/[^/]+/, 'https://other.invalid');
  assert.notEqual(input.request.url, observed.request.url);
  assert.deepEqual(verifyDelivery(valid, input), baseline);
  input.response.status = observed.response.status === 500 ? 200 : 500;
  assert.deepEqual(verifyDelivery(valid, input), baseline);
  assert.equal(checkAcceptance(valid, input, usd), 'satisfied');
});

test('absent observations and malformed body types cannot measure acceptance', () => {
  const inputs = [undefined, null, {}];
  for (const part of ['request', 'response']) {
    const missing = clone(observed);
    delete missing[part].body;
    inputs.push(missing);
    for (const value of [null, 42, [], '\ud800', 'x'.repeat(65537)]) {
      const input = clone(observed);
      input[part].body = value;
      inputs.push(input);
    }
  }
  for (const input of inputs) {
    assert.equal(verifyDelivery(valid, input).verdict, 'invalid');
    assert.equal(checkAcceptance(valid, input, usd), 'not-measured');
  }
});

test('unsupported receipt shapes, numbers, Unicode and keys fail closed', () => {
  for (const value of [1, NaN, Infinity, 1n, [], {}, '\udfff', '\uffff', 'x'.repeat(257)]) {
    const receipt = clone(valid);
    receipt.task.capability = value;
    assert.equal(verifyDelivery(receipt, observed).verdict, 'invalid');
  }
  for (const id of ['did:key:z0', 'did:key:z' + '1'.repeat(47), 'did:key:z' + '2'.repeat(47), 'x'.repeat(500)]) {
    const receipt = clone(valid);
    receipt.agentA.id = id;
    assert.equal(verifyDelivery(receipt, observed).verdict, 'invalid');
  }
  const extra = clone(valid);
  extra.task.unsupported = true;
  assert.equal(verifyDelivery(extra, observed).verdict, 'invalid');
  for (const status of [NaN, Infinity, 200.5, '200', 999]) {
    const input = clone(observed);
    input.response.status = status;
    assert.equal(verifyDelivery(valid, input).verdict, 'invalid');
  }
});
