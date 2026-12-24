import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { RESULT, RULE, authenticated, check, decode, execution, hash, id, integer, parse, signed, tuple, verifiedResult, wire } from './profile.mjs';

// This file is provisioned locally, outside the submitted request.
function policy(bytes) {
  const p = parse(bytes);
  const [buyer, buyerPem, worker, workerPem, task, attempt, mandate, operation, message, attachment, rule, expectedDigest, expectedBytes, start, end, revoked] = tuple(p, 16);
  for (const x of [buyer, worker, task, mandate, operation, message, attachment]) id(x);
  check(buyer !== worker, 'buyer and worker identities must differ');
  check(typeof buyerPem === 'string' && typeof workerPem === 'string');
  const buyerKey = createPublicKey(buyerPem);
  const workerKey = createPublicKey(workerPem);
  check(buyerKey.asymmetricKeyType === 'ed25519' && workerKey.asymmetricKeyType === 'ed25519', 'Ed25519 keys required');
  check(!buyerKey.equals(workerKey), 'buyer and worker keys must differ');
  check(integer(attempt) > 0 && integer(start) < integer(end));
  check(typeof revoked === 'boolean' && rule === RULE);
  const expected = decode(expectedBytes);
  decode(expectedDigest, 32);
  check(hash(expected) === expectedDigest, 'inconsistent local criterion');
  return { buyer, buyerPem, buyerKey, worker, workerPem, task, attempt, mandate, operation, message, attachment, rule, expectedDigest, expected, start, end, revoked };
}

export function receive(dbPath, policyBytes, privatePem, requestBytes, now) {
  const p = policy(policyBytes);
  integer(now);
  const [envelope, payload] = tuple(parse(requestBytes), 2);
  const s = authenticated(envelope, p.workerPem, execution);
  const [, worker, task, attempt, mandate, operation, rule, expected, message, m] = s;
  check(worker === p.worker && task === p.task && mandate === p.mandate, 'identity or mandate mismatch');
  check(rule === p.rule && expected === p.expectedDigest, 'criterion mismatch');
  check(message === p.message && m.attachment_id === p.attachment, 'attachment identity mismatch');
  const bytes = decode(payload);
  check(String(bytes.length) === m.size && hash(bytes) === m.digest.value_b64u, 'attachment integrity mismatch');
  const requestDigest = hash(requestBytes);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`PRAGMA busy_timeout=5000;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS receipts (
        operation TEXT PRIMARY KEY NOT NULL,
        task TEXT NOT NULL UNIQUE,
        attempt INTEGER NOT NULL,
        request_digest TEXT NOT NULL,
        receipt BLOB NOT NULL
      ) STRICT;
      BEGIN IMMEDIATE;`);
    try {
      const prior = db.prepare('SELECT request_digest, receipt FROM receipts WHERE operation=?').get(operation);
      if (prior) {
        check(prior.request_digest === requestDigest, 'operation conflict');
        const saved = Buffer.from(prior.receipt);
        // Verify historical evidence without creating a new decision or signature.
        verifiedResult(parse(saved), p.buyerPem, p.buyer, s);
        db.exec('COMMIT');
        return saved;
      }
      check(!db.prepare('SELECT 1 FROM receipts WHERE task=?').get(task), 'work fenced');
      check(attempt === p.attempt && operation === p.operation, 'unprovisioned attempt or operation');
      check(!p.revoked && now >= p.start && now < p.end, 'mandate inactive');
      const key = createPrivateKey(privatePem);
      check(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(p.buyerKey), 'buyer key mismatch');
      const verdict = bytes.equals(p.expected) && hash(bytes) === p.expectedDigest ? 'accepted' : 'rejected';
      const receipt = wire(signed([RESULT, p.buyer, hash(wire(s)), task, attempt, mandate, operation, rule, expected, verdict], key));
      db.prepare('INSERT INTO receipts VALUES (?, ?, ?, ?, ?)').run(operation, task, attempt, requestDigest, receipt);
      db.exec('COMMIT');
      return receipt;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  } finally {
    db.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [db, config, key, time, fault] = process.argv.slice(2);
    check(typeof time === 'string' && /^(0|[1-9][0-9]*)$/.test(time));
    const receipt = receive(db, readFileSync(config), readFileSync(key), readFileSync(0), Number(time));
    // Test-only fault injection after durable commit and before stdout.
    if (fault === '--exit-after-commit') process.exit(73);
    process.stdout.write(receipt);
  } catch (error) {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  }
}
