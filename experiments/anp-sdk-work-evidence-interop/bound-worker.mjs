// SPDX-License-Identifier: MIT
// Offline synthetic research only.
import { AsyncLocalStorage } from 'node:async_hooks';
import { createPublicKey } from 'node:crypto';
import { parseImSignatureInput } from '@awiki/anp-typescript-sdk';
import { openKernel } from '../cognitive-extension-pilot/kernel.mjs';
import { authenticated, check, decode, execution, hash, id, integer, parse, tuple, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { RECEIPT } from './atomic-receiver.mjs';
import { verifyOriginBinding } from './origin-binding.mjs';

export const DOMAIN = 'cognitive-extension/anp-observation/v1';
const LIMIT = 1048576;
const fields = ['taskId', 'goalId', 'version', 'specDigest', 'metric', 'unit', 'value'];
const identifier = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const digest = /^[a-f0-9]{64}$/;

function copy(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMIT, 'invalid byte input');
  return Buffer.from(bytes);
}

function bundleDigest(bundle) {
  check(typeof bundle === 'string' && bundle.length > 0 && bundle.length <= LIMIT &&
    bundle.isWellFormed() && Buffer.byteLength(bundle, 'utf8') <= LIMIT, 'invalid bundle');
  return hash(Buffer.from(bundle, 'utf8'));
}

function measurement(m) {
  check(m !== null && typeof m === 'object' && Object.getPrototypeOf(m) === Object.prototype &&
    Reflect.ownKeys(m).length === fields.length, 'invalid measurement');
  const out = {};
  for (const k of fields) {
    const d = Object.getOwnPropertyDescriptor(m, k);
    check(d && d.enumerable && 'value' in d, 'invalid measurement field');
    out[k] = d.value;
  }
  for (const k of ['taskId', 'specDigest'])
    check(typeof out[k] === 'string' && digest.test(out[k]), 'invalid measurement digest');
  for (const k of ['goalId', 'metric', 'unit'])
    check(typeof out[k] === 'string' && identifier.test(out[k]), 'invalid measurement identifier');
  check(integer(out.version) > 0 && Number.isSafeInteger(out.value) && !Object.is(out.value, -0), 'invalid measurement number');
  return out;
}

export function observationArtifact(input, bundle) {
  return wire([DOMAIN, measurement(input), bundleDigest(bundle)]);
}

function readArtifact(bytes, bundle) {
  const [domain, input, audit] = tuple(parse(bytes), 3);
  const m = measurement(input);
  check(domain === DOMAIN && audit === bundleDigest(bundle), 'audit binding mismatch');
  check(bytes.equals(wire([DOMAIN, m, audit])), 'noncanonical measurement');
  return m;
}

function publicKey(pem) {
  check(typeof pem === 'string', 'expected public PEM');
  const key = createPublicKey(pem);
  check(key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'pem' }) === pem,
    'canonical Ed25519 public PEM required');
  return key;
}

function policy(bytes, taskId) {
  const [origin, buyer, buyerPem, criterion, start, end, revoked] = tuple(parse(bytes), 7);
  check(origin && typeof origin === 'object' && !Array.isArray(origin), 'invalid origin policy');
  const [, worker, task, attempt, , operation, , expected, message, manifest] = execution(origin.expectedExecution);
  check(task === taskId && operation === origin.operationId && message === origin.messageId &&
    manifest.attachment_id === origin.artifactId, 'execution pin mismatch');
  check(id(buyer) !== worker && !publicKey(buyerPem).equals(publicKey(origin.workerPem)), 'buyer separation required');
  check(integer(start) < integer(end) && revoked === false, 'inactive mandate');
  const expectedBytes = decode(criterion);
  check(hash(expectedBytes) === expected, 'criterion digest mismatch');
  return { bytes, origin, buyer, buyerPem, expectedBytes, task, attempt, operation, start, end };
}

function active(p, time) {
  check(p.start <= integer(time) && time < p.end, 'inactive mandate');
}

function metadata(packet) {
  const proof = parse(packet).origin_proof;
  const names = ['signatureInput', 'signature_input'].filter(k => Object.hasOwn(proof, k));
  check(names.length === 1 && typeof proof[names[0]] === 'string', 'ambiguous signature input');
  const { keyid, nonce, created, expires } = parseImSignatureInput(proof[names[0]]);
  check(typeof keyid === 'string' && keyid.length > 0 && typeof nonce === 'string' &&
    nonce.trim().length > 0 && nonce.length <= 512 && /^[\x20-\x7e]+$/.test(nonce), 'invalid proof metadata');
  return [keyid, nonce, integer(created), integer(expires)];
}

// Both owner callbacks are synchronous, local, pure and non-reentrant.
export function openBoundKernel({ path, trustedAnchorText, lookupPolicy, clock }) {
  check(typeof lookupPolicy === 'function' && typeof clock === 'function', 'missing owner configuration');
  const submissions = new AsyncLocalStorage();

  function current(p, verifiedAt) {
    const now = integer(clock());
    active(p, now);
    check(verifiedAt <= now, 'future receipt');
    check(copy(lookupPolicy(p.task)).equals(p.bytes), 'policy changed');
  }

  const kernel = openKernel({ path, trustedAnchorText, accept(_goal, m) {
    const context = submissions.getStore();
    check(context && context.encoded === JSON.stringify(m), 'missing bound submission');
    current(context.p, context.verifiedAt);
    context.checked = true;
    return true;
  } });

  async function submit(input) {
    const names = ['packet', 'artifact', 'envelope', 'receipt', 'bundle'];
    check(input && typeof input === 'object' && Object.getPrototypeOf(input) === Object.prototype &&
      Reflect.ownKeys(input).length === names.length, 'invalid submission');
    const values = names.map(k => {
      const d = Object.getOwnPropertyDescriptor(input, k);
      check(d && d.enumerable && 'value' in d, 'invalid submission field');
      return k === 'bundle' ? d.value : copy(d.value);
    });
    const [packet, artifact, envelope, receipt, bundle] = values;
    const m = readArtifact(artifact, bundle);
    const p = policy(copy(lookupPolicy(m.taskId)), m.taskId);
    const statement = authenticated(parse(receipt), p.buyerPem, x => tuple(x, 16));
    const verifiedAt = integer(statement[15]);
    active(p, verifiedAt);
    current(p, verifiedAt);
    check(statement[14] === 'accepted', 'buyer did not accept');
    check(artifact.equals(p.expectedBytes), 'criterion bytes mismatch');
    check(await verifyOriginBinding(packet, artifact, envelope, p.origin, verifiedAt) === true, 'origin not verified');
    const expected = [RECEIPT, p.buyer, p.origin.senderDid, p.operation, m.taskId, p.attempt,
      hash(packet), hash(artifact), hash(envelope), hash(p.bytes), ...metadata(packet), 'accepted', verifiedAt];
    check(wire(statement).equals(wire(expected)), 'receipt binding mismatch');
    current(p, verifiedAt);
    const context = { p, verifiedAt, encoded: JSON.stringify(m), checked: false };
    const result = await submissions.run(context, () => kernel.worker.submit(m, bundle));
    current(p, verifiedAt);
    return { ...result, buyer_receipt_verified: true,
      kernel_decision: context.checked ? 'evaluated' : 'historical-match' };
  }

  const owner = Object.freeze({ ...kernel.owner, history(goalId) {
    return kernel.owner.history(goalId).map(row => ({ ...row,
      outcome: row.outcome === null ? null : { ...row.outcome,
        buyer_receipt_verified: false, kernel_decision: 'kernel-history-only' }
    }));
  } });
  const worker = Object.freeze({ propose: kernel.worker.propose, submit });
  return Object.freeze({ owner, worker, close: kernel.close });
}
