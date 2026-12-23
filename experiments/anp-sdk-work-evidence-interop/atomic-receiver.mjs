// SPDX-License-Identifier: MIT
// Synthetic, offline research pilot. All policy and clock inputs are local.
import { DatabaseSync } from 'node:sqlite';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { parseImSignatureInput } from '@awiki/anp-typescript-sdk';
import { authenticated, check, decode, execution, hash, id, integer, parse, signed, tuple, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { verifyOriginBinding } from './origin-binding.mjs';

export const RECEIPT = 'anp-work-evidence/atomic-origin-receipt/v1';
const LIMIT = 1048576;

function copy(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length <= LIMIT, 'invalid input size');
  return Buffer.from(bytes);
}

function publicKey(pem) {
  check(typeof pem === 'string', 'expected public PEM');
  const key = createPublicKey(pem);
  check(key.asymmetricKeyType === 'ed25519', 'Ed25519 required');
  check(key.export({ type: 'spki', format: 'pem' }) === pem, 'noncanonical public PEM');
  return key;
}

function trusted(bytes) {
  const [origin, buyer, buyerPem, criterion, start, end, revoked] = tuple(parse(bytes), 7);
  check(origin && typeof origin === 'object' && !Array.isArray(origin), 'invalid origin policy');
  const s = execution(origin.expectedExecution);
  const [, worker, task, attempt, , operation, , expected, message, manifest] = s;
  check(id(buyer) !== worker, 'buyer and worker identities must differ');
  const buyerKey = publicKey(buyerPem);
  check(!buyerKey.equals(publicKey(origin.workerPem)), 'buyer and worker keys must differ');
  check(origin.operationId === operation && origin.messageId === message && origin.artifactId === manifest.attachment_id, 'inconsistent execution pins');
  check(integer(start) < integer(end) && typeof revoked === 'boolean', 'invalid mandate');
  const expectedBytes = decode(criterion);
  check(hash(expectedBytes) === expected, 'inconsistent local criterion');
  return { origin, buyer, buyerPem, buyerKey, expectedBytes, start, end, revoked,
    task, attempt, operation, sender: origin.senderDid, policyDigest: hash(bytes) };
}

function active(p, time) {
  check(!p.revoked && p.start <= integer(time) && time < p.end, 'mandate inactive');
}

// The existing verifier exposes only true. Read its authenticated proof again
// through the SDK parser, without interpreting the signature grammar locally.
function proofMetadata(packet) {
  const proof = parse(packet).origin_proof;
  const names = ['signatureInput', 'signature_input'].filter(k => Object.hasOwn(proof, k));
  check(names.length === 1 && typeof proof[names[0]] === 'string', 'ambiguous signature input');
  const { keyid, nonce, created, expires } = parseImSignatureInput(proof[names[0]]);
  check(typeof keyid === 'string' && keyid.length > 0, 'missing signing key');
  check(typeof nonce === 'string' && nonce.trim().length > 0 && nonce.length <= 512 && /^[\x20-\x7e]+$/.test(nonce), 'invalid signed nonce');
  return [keyid, nonce, integer(created), integer(expires)];
}

function open(path) {
  check(typeof path === 'string' && path.length > 0 && path !== ':memory:', 'file database required');
  const db = new DatabaseSync(path);
  try {
    db.exec(`PRAGMA busy_timeout=5000;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS atomic_receipts (
        operation TEXT PRIMARY KEY NOT NULL,
        task TEXT NOT NULL UNIQUE,
        attempt INTEGER NOT NULL,
        sender TEXT NOT NULL,
        nonce TEXT NOT NULL,
        verified_at INTEGER NOT NULL,
        packet_digest TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        envelope_digest TEXT NOT NULL,
        policy_digest TEXT NOT NULL,
        receipt BLOB NOT NULL,
        UNIQUE(sender, nonce)
      ) STRICT;`);
    const mode = db.prepare('PRAGMA journal_mode').get().journal_mode;
    check(['delete', 'truncate', 'persist', 'wal'].includes(mode), 'durable journal required');
    check(db.prepare('PRAGMA synchronous').get().synchronous === 2, 'FULL required');
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function statement(p, digests, metadata, verdict, time) {
  return [RECEIPT, p.buyer, p.sender, p.operation, p.task, p.attempt,
    ...digests, p.policyDigest, ...metadata, verdict, time];
}

function checkRow(row, p, digests) {
  check(row.operation === p.operation && row.task === p.task && row.attempt === p.attempt &&
    row.sender === p.sender && row.packet_digest === digests[0] &&
    row.artifact_digest === digests[1] && row.envelope_digest === digests[2] &&
    row.policy_digest === p.policyDigest, 'operation conflict');
  integer(row.verified_at);
  check(row.receipt.length <= LIMIT, 'oversized receipt');
}

function historical(row, p, digests, metadata, verdict) {
  checkRow(row, p, digests);
  check(row.nonce === metadata[1], 'stored nonce mismatch');
  const saved = Buffer.from(row.receipt);
  const expected = statement(p, digests, metadata, verdict, row.verified_at);
  const actual = authenticated(parse(saved), p.buyerPem, s => tuple(s, expected.length));
  check(wire(actual).equals(wire(expected)), 'receipt binding mismatch');
  return saved;
}

// fault is exclusively for local crash tests. Never derive it from evidence.
export async function receive(dbPath, policyBytes, privatePem, packetBytes, artifactBytes, envelopeBytes, now, fault) {
  integer(now);
  const policy = copy(policyBytes);
  const p = trusted(policy);
  const packet = copy(packetBytes);
  const artifact = copy(artifactBytes);
  const envelope = copy(envelopeBytes);
  const pem = typeof privatePem === 'string' ? privatePem : copy(privatePem);
  const digests = [hash(packet), hash(artifact), hash(envelope)];
  const verdict = artifact.equals(p.expectedBytes) ? 'accepted' : 'rejected';
  const db = open(dbPath);
  try {
    const lookup = db.prepare('SELECT * FROM atomic_receipts WHERE operation=?');
    for (;;) {
      const snapshot = lookup.get(p.operation);
      if (snapshot) checkRow(snapshot, p, digests);
      const time = snapshot ? snapshot.verified_at : now;
      check(time <= now, 'verification time in future');
      active(p, time);
      check(await verifyOriginBinding(packet, artifact, envelope, p.origin, time) === true, 'origin not verified');
      const metadata = proofMetadata(packet);
      const nonce = metadata[1];
      const prior = snapshot && historical(snapshot, p, digests, metadata, verdict);

      // No await while holding the write lock. A concurrent winner must pass
      // the entire historical verification path at its own signed timestamp.
      db.exec('BEGIN IMMEDIATE');
      try {
        const current = lookup.get(p.operation);
        if (current) {
          checkRow(current, p, digests);
          if (!snapshot || current.verified_at !== time) {
            db.exec('ROLLBACK');
            continue;
          }
          const saved = historical(current, p, digests, metadata, verdict);
          check(saved.equals(prior), 'receipt changed');
          db.exec('COMMIT');
          return saved;
        }
        check(!snapshot, 'receipt disappeared');
        check(!db.prepare('SELECT 1 FROM atomic_receipts WHERE task=?').get(p.task), 'work fenced');
        check(!db.prepare('SELECT 1 FROM atomic_receipts WHERE sender=? AND nonce=?').get(p.sender, nonce), 'nonce replay');
        const key = createPrivateKey(pem);
        check(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(p.buyerKey), 'buyer key mismatch');
        const receipt = wire(signed(statement(p, digests, metadata, verdict, time), key));
        check(receipt.length <= LIMIT, 'oversized receipt');
        db.prepare(`INSERT INTO atomic_receipts
          (operation, task, attempt, sender, nonce, verified_at, packet_digest,
           artifact_digest, envelope_digest, policy_digest, receipt)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
          .run(p.operation, p.task, p.attempt, p.sender, nonce, time, ...digests, p.policyDigest, receipt);
        if (fault === 'before-commit') process.exit(72);
        db.exec('COMMIT');
        if (fault === 'after-commit') process.exit(73);
        return receipt;
      } catch (error) {
        if (db.isTransaction) db.exec('ROLLBACK');
        throw error;
      }
    }
  } finally {
    db.close();
  }
}
