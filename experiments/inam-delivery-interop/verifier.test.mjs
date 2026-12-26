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

import { createHash, generateKeyPairSync, sign } from 'node:crypto';

// Independent canonicalization for synthetic string-only receipt trees.
function fixtureCanonical(value) {
  return JSON.stringify(value, (_, member) => {
    if (member === null || typeof member !== 'object') return member;
    return Object.fromEntries(Object.keys(member).sort().map(key => [key, member[key]]));
  });
}

function fixtureId(identity) {
  return 'sha256:' + createHash('sha256').update(fixtureCanonical(identity)).digest('hex');
}

function fixtureDid(rawKey) {
  const digits = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const bytes = Buffer.concat([Buffer.from([0xed, 0x01]), rawKey]);
  let number = BigInt('0x' + bytes.toString('hex'));
  let encoded = '';
  while (number > 0n) {
    encoded = digits[Number(number % 58n)] + encoded;
    number /= 58n;
  }
  return 'did:key:z' + encoded;
}

function fixtureParty() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const { x } = publicKey.export({ format: 'jwk' });
  return { id: fixtureDid(Buffer.from(x, 'base64url')), privateKey };
}

const buyer = fixtureParty();
const seller = fixtureParty();

const fullSettlement = {
  paymentRef: 'synthetic / reference\né',
  amount: '00012.3400',
  currency: 'CAD',
  method: 'test.v1_local-2',
  network: 'testnet:Local_01',
  transaction: 'Synthetic0123456789',
  authorizationCommitment: '0x' + 'ab'.repeat(32)
};

function fixtureIdentity(receipt) {
  const { jobId, agentA, agentB, task, result, verification } = receipt;
  const identity = { jobId, agentA, agentB, task, result };
  if (Object.hasOwn(receipt, 'settlement')) identity.settlement = receipt.settlement;
  return { ...identity, verification };
}

function syntheticReceipt(extra = {}) {
  const identity = fixtureIdentity({
    jobId: 'synthetic-settlement-test',
    agentA: { id: buyer.id, role: 'requester' },
    agentB: { id: seller.id, role: 'worker' },
    task: clone(valid.task),
    result: clone(valid.result),
    verification: clone(valid.verification),
    ...extra
  });
  const content = {
    receiptVersion: '1.0',
    receiptId: fixtureId(identity),
    ...identity
  };
  const message = Buffer.from(fixtureCanonical(content), 'utf8');
  return {
    ...content,
    signatures: {
      agentA: sign(null, message, buyer.privateKey).toString('base64'),
      agentB: sign(null, message, seller.privateKey).toString('base64')
    }
  };
}

function assertMalformed(receipt) {
  assert.deepEqual(verifyDelivery(receipt, observed), {
    verdict: 'invalid', failedChecks: ['malformedInput'], checks: null
  });
  assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
}

test('absent and empty settlement produce distinct signed receipt IDs', () => {
  const absent = syntheticReceipt();
  const empty = syntheticReceipt({ settlement: {} });
  assert.notEqual(absent.receiptId, empty.receiptId);
  assert.notDeepEqual(absent.signatures, empty.signatures);
  for (const receipt of [absent, empty]) {
    assert.deepEqual(verifyDelivery(receipt, observed), verifyDelivery(valid, observed));
  }
  absent.settlement = {};
  delete empty.settlement;
  for (const receipt of [absent, empty]) {
    const result = verifyDelivery(receipt, observed);
    assert.equal(result.verdict, 'invalid');
    assert.deepEqual(result.failedChecks, ['receiptId', 'sellerSignature', 'buyerSignature']);
  }
});

test('full and partial settlement preserve exact signed strings', () => {
  const baseline = verifyDelivery(valid, observed);
  const settlements = [
    fullSettlement,
    ...Object.entries(fullSettlement).map(([key, value]) => ({ [key]: value })),
    { paymentRef: '' },
    { paymentRef: ' \t\n' },
    { paymentRef: '😀'.repeat(128) },
    { amount: '0', currency: 'a', method: '0' },
    { amount: '0.00', currency: 'Ab09'.repeat(4), method: 'a' + '-'.repeat(31) },
    { amount: '9'.repeat(256) },
    { network: 'a-0:_', transaction: '0'.repeat(16) },
    { network: 'abcdefgh:' + 'A'.repeat(32), transaction: 'Z'.repeat(128) }
  ];
  for (const settlement of settlements) {
    const receipt = syntheticReceipt({ settlement: clone(settlement) });
    const before = clone(receipt);
    assert.deepEqual(verifyDelivery(receipt, observed), baseline);
    assert.deepEqual(receipt, before);
  }
  const ids = ['1', '01', '1.0', '1.00'].map(amount =>
    syntheticReceipt({ settlement: { amount } }).receiptId
  );
  assert.equal(new Set(ids).size, ids.length);
});

test('settlement insertion order and unsigned metadata leave evidence unchanged', () => {
  const original = syntheticReceipt({ settlement: clone(fullSettlement) });
  const reversed = Object.fromEntries(Object.entries(fullSettlement).reverse());
  const reordered = syntheticReceipt({ settlement: reversed });
  assert.equal(reordered.receiptId, original.receiptId);
  assert.deepEqual(reordered.signatures, original.signatures);
  const receipt = Object.fromEntries(Object.entries(reordered).reverse());
  receipt.status = 'draft';
  receipt.visibility = 'private';
  receipt.dispute = { status: 'open', windowClosesAt: null };
  assert.deepEqual(verifyDelivery(receipt, observed), verifyDelivery(original, observed));
});

test('settlement tampering invalidates the ID and both signatures', () => {
  const replacements = {
    paymentRef: 'another synthetic reference',
    amount: '12.34',
    currency: 'USD',
    method: 'other',
    network: 'local:2',
    transaction: 'A'.repeat(16),
    authorizationCommitment: '0x' + '0'.repeat(64)
  };
  for (const [key, replacement] of Object.entries(replacements)) {
    const receipt = syntheticReceipt({ settlement: clone(fullSettlement) });
    receipt.settlement[key] = replacement;
    const changed = verifyDelivery(receipt, observed);
    assert.equal(changed.verdict, 'invalid');
    assert.deepEqual(changed.failedChecks, ['receiptId', 'sellerSignature', 'buyerSignature']);

    receipt.receiptId = fixtureId(fixtureIdentity(receipt));
    const recomputed = verifyDelivery(receipt, observed);
    assert.equal(recomputed.verdict, 'invalid');
    assert.equal(recomputed.checks.receiptId, true);
    assert.deepEqual(recomputed.failedChecks, ['sellerSignature', 'buyerSignature']);
    assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
  }
});

test('settlement does not bypass signature validation for either role', () => {
  const original = syntheticReceipt({ settlement: clone(fullSettlement) });
  for (const [party, failed] of [['agentA', 'buyerSignature'], ['agentB', 'sellerSignature']]) {
    const receipt = clone(original);
    const bytes = Buffer.from(receipt.signatures[party], 'base64');
    bytes[0] ^= 1;
    receipt.signatures[party] = bytes.toString('base64');
    const result = verifyDelivery(receipt, observed);
    assert.equal(result.verdict, 'invalid');
    assert.deepEqual(result.failedChecks, [failed]);
    assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');

    for (const bad of [undefined, null, 0, [], {}, '', '!!!', 'A'.repeat(88),
      original.signatures[party] + '\n']) {
      receipt.signatures[party] = bad;
      assertMalformed(receipt);
    }
  }
  const swapped = clone(original);
  swapped.signatures = {
    agentA: original.signatures.agentB,
    agentB: original.signatures.agentA
  };
  const result = verifyDelivery(swapped, observed);
  assert.equal(result.verdict, 'invalid');
  assert.deepEqual(result.failedChecks, ['sellerSignature', 'buyerSignature']);
  const missing = clone(original);
  delete missing.signatures.agentB;
  assertMalformed(missing);
});

test('fresh signed settlement still requires valid public key encodings', () => {
  for (const party of ['agentA', 'agentB']) {
    for (const id of ['did:key:z0', 'did:key:z' + '1'.repeat(47), 'did:key:z' + '2'.repeat(47)]) {
      const receipt = syntheticReceipt({
        settlement: clone(fullSettlement),
        [party]: { id, role: party === 'agentA' ? 'requester' : 'worker' }
      });
      assertMalformed(receipt);
      if (party === 'agentA') {
        delete receipt.signatures.agentA;
        assertMalformed(receipt);
      }
    }
  }
});

test('settlement on a seller-only draft decides nothing', () => {
  const receipt = syntheticReceipt({ settlement: clone(fullSettlement) });
  receipt.status = 'draft';
  delete receipt.signatures.agentA;
  const result = verifyDelivery(receipt, observed);
  assert.equal(result.verdict, 'decides-nothing');
  assert.deepEqual(result.failedChecks, ['buyerSignature']);
  assert.equal(result.checks.receiptId, true);
  assert.equal(result.checks.sellerSignature, true);
  assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
});

test('signed settlement cannot override observed byte mismatches', () => {
  const receipt = syntheticReceipt({ settlement: clone(fullSettlement) });
  for (const [part, failed] of [['request', 'specHashMatchesObserved'], ['response', 'outputHashMatchesObserved']]) {
    const input = clone(observed);
    input[part].body += '\n';
    const result = verifyDelivery(receipt, input);
    assert.equal(result.verdict, 'not-these-bytes');
    assert.deepEqual(result.failedChecks, [failed]);
    assert.equal(result.checks.sellerSignature && result.checks.buyerSignature, true);
    assert.equal(checkAcceptance(receipt, input, usd), 'not-measured');
  }
});

test('settlement must be a strict optional object with string members', () => {
  const original = syntheticReceipt({ settlement: {} });
  for (const settlement of [undefined, null, false, 0, '', [], new Date(),
    { unknown: 'value' }, { amount: '1', extra: 'value' },
    { constructor: 'value' }, { ['__proto__']: 'value' },
    { [Symbol('unknown')]: 'value' }, Object.create({ amount: '1' }),
    Object.defineProperty({}, 'amount', { value: '1' })]) {
    assertMalformed({ ...original, settlement });
  }
  for (const key of Object.keys(fullSettlement)) {
    for (const value of [undefined, null, false, 0, 1n, [], {}, new String('1')]) {
      assertMalformed({ ...original, settlement: { [key]: value } });
    }
  }
  let reads = 0;
  const accessor = {
    enumerable: true,
    get() {
      reads++;
      return '1';
    }
  };
  const member = Object.defineProperty({}, 'amount', accessor);
  assertMalformed({ ...original, settlement: member });
  const receipt = Object.defineProperty(clone(original), 'settlement', accessor);
  assertMalformed(receipt);
  assert.equal(reads, 0);
});

test('fresh signatures cannot make malformed settlement strings valid', () => {
  const invalid = {
    paymentRef: ['\ud800', '\udfff', '\ufdd0', '\ufffe', '\uffff', '\u{1fffe}',
      'x'.repeat(257), '😀'.repeat(129)],
    amount: ['', '-1', '+1', '.5', '1.', '1.2.3', '1e3', ' 1', '1 ', '1,000',
      'NaN', 'Infinity', '１２', '1'.repeat(257)],
    currency: ['', 'US-D', 'US_D', 'USD ', '€', 'Ａ', 'A'.repeat(17)],
    method: ['', '.abc', '_abc', '-abc', 'Abc', 'a/B', 'a b', 'a'.repeat(33)],
    network: ['', 'ab:1', 'abcdefghi:1', 'ABC:1', 'a_b:1', 'abc:', 'abc',
      'abc:1:2', 'abc:x.y', 'abc:' + 'x'.repeat(33)],
    transaction: ['', 'x'.repeat(15), 'x'.repeat(129), 'x'.repeat(15) + '-',
      'x'.repeat(15) + '_', 'x'.repeat(15) + 'é'],
    authorizationCommitment: ['', 'a'.repeat(64), '0X' + 'a'.repeat(64),
      '0x' + 'A'.repeat(64), '0x' + 'g'.repeat(64), '0x' + 'a'.repeat(63),
      '0x' + 'a'.repeat(65)]
  };
  for (const [key, values] of Object.entries(invalid)) {
    for (const value of values) {
      assertMalformed(syntheticReceipt({ settlement: { [key]: value } }));
    }
  }
  for (const [key, value] of Object.entries(fullSettlement)) {
    if (key === 'paymentRef') continue;
    for (const suffix of ['\n', '\r', '\r\n', '\u2028', '\u2029', '\0']) {
      assertMalformed(syntheticReceipt({ settlement: { [key]: value + suffix } }));
    }
  }
  assertMalformed(syntheticReceipt({ settlement: { unsupported: 'signed' } }));
});

test('signed settlement supplies no payment or acceptance inference', () => {
  const receipt = syntheticReceipt({ settlement: clone(fullSettlement) });
  const result = verifyDelivery(receipt, observed);
  assert.deepEqual(result, verifyDelivery(valid, observed));
  assert.deepEqual(Object.keys(result).sort(), ['checks', 'failedChecks', 'verdict']);
  assert.deepEqual(Object.keys(result.checks), [
    'receiptId', 'sellerSignature', 'buyerSignature', 'specHashMatchesObserved', 'outputHashMatchesObserved'
  ]);
  assert.equal(receipt.settlement.currency, 'CAD');
  assert.equal(checkAcceptance(receipt, observed), 'not-measured');
  assert.equal(checkAcceptance(receipt, observed, usd), 'satisfied');
  assert.equal(checkAcceptance(receipt, observed, cad), 'rejected');
  assert.equal(checkAcceptance(receipt, observed, { ...usd, settlement: true }), 'not-measured');
});

test('synthetic identity-point public key rejects an invalid signature', () => {
  // Negative regression check. Product key handling remains unchanged.
  const identityPoint = Buffer.alloc(32);
  identityPoint[0] = 1;
  const id = fixtureDid(identityPoint);
  for (const party of ['agentA', 'agentB']) {
    const receipt = syntheticReceipt({
      settlement: clone(fullSettlement),
      [party]: { id, role: party === 'agentA' ? 'requester' : 'worker' }
    });
    const result = verifyDelivery(receipt, observed);
    assert.equal(result.verdict, 'invalid',
      `Runtime accepted an invalid signature under an identity-point key for ${party}`);
    assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
  }
});

test('degenerate identity-point signature does not authenticate settlement', () => {
  const identityPoint = Buffer.alloc(32);
  identityPoint[0] = 1;
  const degenerateSignature = Buffer.alloc(64);
  degenerateSignature[0] = 1;
  const id = fixtureDid(identityPoint);
  for (const party of ['agentA', 'agentB']) {
    const receipt = syntheticReceipt({
      settlement: clone(fullSettlement),
      [party]: { id, role: party === 'agentA' ? 'requester' : 'worker' }
    });
    receipt.signatures[party] = degenerateSignature.toString('base64');
    const result = verifyDelivery(receipt, observed);
    assert.equal(result.verdict, 'invalid');
    assert.equal(checkAcceptance(receipt, observed, usd), 'not-measured');
  }
});
