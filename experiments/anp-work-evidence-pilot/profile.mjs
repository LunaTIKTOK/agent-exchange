import { createHash, sign, verify, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const EXEC = 'work-evidence-pilot/execution/v1';
export const RESULT = 'work-evidence-pilot/result/v1';
export const RULE = 'exact-uploaded-bytes/v1';
export const encode = x => Buffer.from(x).toString('base64url');
export const hash = bytes => createHash('sha256').update(bytes).digest('base64url');
export const wire = x => Buffer.from(JSON.stringify(x), 'utf8');

export function check(ok, reason = 'invalid field') {
  if (!ok) throw new Error(reason);
}

export function tuple(x, n) {
  check(Array.isArray(x) && x.length === n, 'invalid tuple');
  return x;
}

export function id(x) {
  check(typeof x === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x));
  return x;
}

export function integer(x) {
  check(Number.isSafeInteger(x) && x >= 0 && !Object.is(x, -0));
  return x;
}

export function decode(x, length) {
  check(typeof x === 'string' && /^[A-Za-z0-9_-]*$/.test(x));
  const bytes = Buffer.from(x, 'base64url');
  check(encode(bytes) === x && (length === undefined || bytes.length === length), 'invalid base64url');
  return bytes;
}

// The wire format deliberately admits exactly one JSON serialization.
// Comparing original bytes also rejects duplicate object keys and invalid UTF-8.
export function parse(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length <= 1048576, 'invalid input size');
  const value = JSON.parse(bytes.toString('utf8'));
  check(bytes.equals(wire(value)), 'noncanonical JSON');
  return value;
}

function fields(x, names) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x));
  check(JSON.stringify(Object.keys(x)) === JSON.stringify(names), 'invalid manifest fields or order');
}

export function manifest(m) {
  fields(m, ['attachment_id', 'mime_type', 'size', 'digest', 'access_info', 'encryption_info']);
  id(m.attachment_id);
  check(m.mime_type === 'text/plain', 'unsupported MIME type');
  check(typeof m.size === 'string' && /^(0|[1-9][0-9]{0,8})$/.test(m.size), 'invalid size');
  fields(m.digest, ['alg', 'value_b64u']);
  check(m.digest.alg === 'sha-256');
  decode(m.digest.value_b64u, 32);
  fields(m.access_info, ['object_uri']);
  const uri = m.access_info.object_uri;
  check(typeof uri === 'string' && /^https:\/\/fixtures\.invalid\/[A-Za-z0-9_-]{1,128}$/.test(uri), 'invalid fixture URI');
  fields(m.encryption_info, ['mode']);
  check(m.encryption_info.mode === 'none', 'encrypted or unsupported attachment');
  return m;
}

export function execution(s) {
  const [type, worker, task, attempt, mandate, operation, criterion, expected, message, m] = tuple(s, 10);
  check(type === EXEC);
  for (const x of [worker, task, mandate, operation, message]) id(x);
  check(integer(attempt) > 0);
  check(criterion === RULE, 'unsupported criterion');
  decode(expected, 32);
  manifest(m);
  return s;
}

export function result(s) {
  const [type, buyer, executionDigest, task, attempt, mandate, operation, criterion, expected, verdict] = tuple(s, 10);
  check(type === RESULT);
  for (const x of [buyer, task, mandate, operation]) id(x);
  check(integer(attempt) > 0);
  decode(executionDigest, 32);
  decode(expected, 32);
  check(criterion === RULE && ['accepted', 'rejected'].includes(verdict));
  return s;
}

export function signed(statement, privateKey) {
  return [statement, encode(sign(null, wire(statement), privateKey))];
}

export function authenticated(envelope, publicPem, validate) {
  const [statement, signature] = tuple(envelope, 2);
  validate(statement);
  check(typeof publicPem === 'string');
  const key = createPublicKey(publicPem);
  check(key.asymmetricKeyType === 'ed25519' && verify(null, wire(statement), key, decode(signature, 64)), 'invalid signature');
  return statement;
}

// Authenticate either historical verdict against an independently expected execution.
export function verifiedResult(receipt, buyerPem, buyerId, statement) {
  const [, worker, task, attempt, mandate, operation, rule, expected] = execution(statement);
  check(id(buyerId) !== worker, 'buyer and worker identities must differ');
  const r = authenticated(receipt, buyerPem, result);
  const bound = [RESULT, buyerId, hash(wire(statement)), task, attempt, mandate, operation, rule, expected, r[9]];
  check(wire(r).equals(wire(bound)), 'receipt binding mismatch');
  return r;
}

// This Boolean describes historical evidence only.
export function settlementPrecondition(receipt, buyerPem, buyerId, statement) {
  try {
    return verifiedResult(receipt, buyerPem, buyerId, statement)[9] === 'accepted';
  } catch {
    return false;
  }
}

// Synthetic worker process. Only the worker receives this private key.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const statement = execution(parse(readFileSync(0)));
  process.stdout.write(wire(signed(statement, readFileSync(process.argv[2]))));
}
