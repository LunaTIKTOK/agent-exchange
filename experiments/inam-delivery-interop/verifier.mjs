import { createHash, createPublicKey, verify } from 'node:crypto';

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const hashPattern = /^sha256:[0-9a-f]{64}$/;
const own = (object, key) => Object.hasOwn(object, key);

function requireValue(condition) {
  if (!condition) throw new TypeError('Unsupported or malformed fixture input');
}

function string(value, limit = 256) {
  requireValue(typeof value === 'string' && value.length <= limit && value.isWellFormed());
  requireValue(!/[\uFDD0-\uFDEF\uFFFE\uFFFF]/u.test(value));
  for (const character of value) {
    requireValue((character.codePointAt(0) & 0xffff) < 0xfffe);
  }
  return value;
}

function record(value, required, optional = []) {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value));
  const prototype = Object.getPrototypeOf(value);
  requireValue(prototype === Object.prototype || prototype === null);
  const keys = Reflect.ownKeys(value);
  requireValue(keys.length <= required.length + optional.length);
  for (const key of keys) {
    requireValue(required.includes(key) || optional.includes(key));
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireValue(descriptor.enumerable && own(descriptor, 'value'));
  }
  for (const key of required) requireValue(own(value, key));
}

function fields(value, names) {
  record(value, names);
  for (const name of names) requireValue(string(value[name]).length > 0);
}

const settlementPatterns = {
  paymentRef: null,
  amount: /^[0-9]+(?:\.[0-9]+)?(?![\s\S])/,
  currency: /^[A-Za-z0-9]{1,16}(?![\s\S])/,
  method: /^[a-z0-9][a-z0-9._-]{0,31}(?![\s\S])/,
  network: /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}(?![\s\S])/,
  transaction: /^[A-Za-z0-9]{16,128}(?![\s\S])/,
  authorizationCommitment: /^0x[0-9a-f]{64}(?![\s\S])/
};

function settlement(value) {
  record(value, [], Object.keys(settlementPatterns));
  for (const key of Object.keys(value)) {
    const member = string(value[key]);
    const pattern = settlementPatterns[key];
    if (pattern !== null) requireValue(pattern.test(member));
  }
}

// Private JCS subset for validated, string-only receipt trees.
// Array.prototype.sort uses UTF-16 code unit order without a comparator.
function canonical(value) {
  if (typeof value === 'string') return JSON.stringify(string(value));
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value));
  return '{' + Object.keys(value).sort().map(key =>
    JSON.stringify(string(key)) + ':' + canonical(value[key])
  ).join(',') + '}';
}

function sha256(bytes) {
  return 'sha256:' + createHash('sha256').update(bytes).digest('hex');
}

function publicKey(did) {
  requireValue(/^did:key:z[1-9A-HJ-NP-Za-km-z]{47}$/.test(string(did, 56)));
  const encoded = did.slice(9);
  let n = 0n;
  for (const digit of encoded) {
    const index = alphabet.indexOf(digit);
    requireValue(index >= 0);
    n = n * 58n + BigInt(index);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const bytes = Buffer.from(hex, 'hex');
  requireValue(encoded[0] !== '1' && bytes.length === 34);
  requireValue(bytes[0] === 0xed && bytes[1] === 0x01);
  return createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: bytes.subarray(2).toString('base64url') }
  });
}

function signatureValid(did, signature, message) {
  const key = publicKey(did);
  requireValue(string(signature, 88).length === 88);
  const bytes = Buffer.from(signature, 'base64');
  requireValue(bytes.length === 64 && bytes.toString('base64') === signature);
  return verify(null, message, key, bytes);
}

function signedContent(receipt) {
  record(receipt, ['receiptVersion', 'receiptId', 'jobId', 'agentA', 'agentB', 'task', 'result', 'verification', 'signatures'], ['settlement', 'status', 'dispute', 'visibility']);
  requireValue(receipt.receiptVersion === '1.0');
  requireValue(hashPattern.test(string(receipt.receiptId)) && string(receipt.jobId).length > 0);
  fields(receipt.agentA, ['id', 'role']);
  fields(receipt.agentB, ['id', 'role']);
  requireValue(receipt.agentA.role === 'requester' && receipt.agentB.role === 'worker');
  requireValue(receipt.agentA.id !== receipt.agentB.id);
  fields(receipt.task, ['capability', 'specHash', 'createdAt']);
  fields(receipt.result, ['outputHash', 'completedAt']);
  if (own(receipt, 'settlement')) settlement(receipt.settlement);
  fields(receipt.verification, ['method', 'outcome']);
  requireValue(hashPattern.test(receipt.task.specHash) && hashPattern.test(receipt.result.outputHash));
  record(receipt.signatures, ['agentB'], ['agentA']);
  for (const key of ['status', 'visibility']) {
    if (own(receipt, key)) string(receipt[key]);
  }
  if (own(receipt, 'dispute')) {
    record(receipt.dispute, ['status', 'windowClosesAt']);
    string(receipt.dispute.status);
    if (receipt.dispute.windowClosesAt !== null) string(receipt.dispute.windowClosesAt);
  }
  const { signatures, status, dispute, visibility, ...content } = receipt;
  return content;
}

function observedHashes(observed) {
  record(observed, ['request', 'response'], ['derivation']);
  if (own(observed, 'derivation')) string(observed.derivation, 512);
  const { request, response } = observed;
  record(request, ['method', 'url', 'body']);
  record(response, ['status', 'body']);
  requireValue(/^[A-Z]{1,16}$/.test(string(request.method, 16)));
  requireValue(Number.isInteger(response.status) && response.status >= 100 && response.status <= 599);
  const url = string(request.url, 2048);
  // Preserve the literal path and query. Never normalize or fetch the URL.
  const match = /^https:\/\/[a-z0-9.-]+(\/[\x21-\x7e]*)$/.exec(url);
  requireValue(match && !url.includes('#') && !url.includes('\\'));
  const requestBody = string(request.body, 65536);
  const responseBody = string(response.body, 65536);
  const requestBytes = Buffer.concat([
    Buffer.from(request.method + ' ' + match[1] + '\n', 'utf8'),
    Buffer.from(requestBody, 'utf8')
  ]);
  return { specHash: sha256(requestBytes), outputHash: sha256(Buffer.from(responseBody, 'utf8')) };
}

/** Evidence only. The caller supplies parsed synthetic fixture objects. */
export function verifyDelivery(receipt, observed) {
  try {
    const content = signedContent(receipt);
    const { receiptVersion, receiptId, ...identity } = content;
    const message = Buffer.from(canonical(content), 'utf8');
    const hashes = observedHashes(observed);
    const hasBuyer = own(receipt.signatures, 'agentA');
    // Validate the buyer DID even when its signature is absent.
    if (!hasBuyer) publicKey(content.agentA.id);
    const checks = {
      receiptId: sha256(canonical(identity)) === receiptId,
      sellerSignature: signatureValid(content.agentB.id, receipt.signatures.agentB, message),
      buyerSignature: hasBuyer && signatureValid(content.agentA.id, receipt.signatures.agentA, message),
      specHashMatchesObserved: content.task.specHash === hashes.specHash,
      outputHashMatchesObserved: content.result.outputHash === hashes.outputHash
    };
    const failedChecks = Object.keys(checks).filter(key => !checks[key]);
    let verdict;
    if (!checks.receiptId || !checks.sellerSignature || (hasBuyer && !checks.buyerSignature)) {
      verdict = 'invalid';
    } else if (!hasBuyer) {
      verdict = 'decides-nothing';
    } else if (!checks.specHashMatchesObserved || !checks.outputHashMatchesObserved) {
      verdict = 'not-these-bytes';
    } else {
      verdict = 'weighs-against-claim';
    }
    return { verdict, failedChecks, checks };
  } catch {
    return { verdict: 'invalid', failedChecks: ['malformedInput'], checks: null };
  }
}

/** Example local predicate. Never read expectations from the receipt or response. */
export function checkAcceptance(receipt, observed, criterion) {
  const evidence = verifyDelivery(receipt, observed);
  if (evidence.verdict !== 'weighs-against-claim') return 'not-measured';
  try {
    record(criterion, ['kind', 'expectedCurrency', 'expectedTicker']);
    requireValue(criterion.kind === 'report-fields-v1');
    requireValue(/^[A-Z]{3}$/.test(string(criterion.expectedCurrency, 3)));
    requireValue(/^[A-Z]{1,10}$/.test(string(criterion.expectedTicker, 10)));
    // The supported response is deliberately the exact flat fixture grammar.
    // This excludes duplicate members, escapes and ambiguous numeric values.
    const match = /^\{"ticker":"([A-Z]{1,10})","revenue":"[0-9]{1,20}\.[0-9]{2}","currency":"([A-Z]{3})"\}$/.exec(observed.response.body);
    requireValue(match !== null);
    return match[1] === criterion.expectedTicker && match[2] === criterion.expectedCurrency
      ? 'satisfied' : 'rejected';
  } catch {
    return 'not-measured';
  }
}
