// guard.mjs
import {
  createHash, createCipheriv, createDecipheriv, randomBytes
} from 'node:crypto';
import { types } from 'node:util';
import {
  verifyDelivery, checkAcceptance
} from '../inam-delivery-interop/verifier.mjs';

// Local synthetic adapter only. The host, SDK, clock and verifier are trusted.
// Method/request commitments are owner declarations, not transport verification.
// Historical delivery evidence never independently authorizes an operation.

const ZERO = 'sha256:' + '0'.repeat(64);
const HASH = /^sha256:[0-9a-f]{64}$/;
const MAX_EVENTS = 8;
const MAX_ISSUED = 1024;
const issued = new Set();

function requireValue(ok, message = 'Malformed input') {
  if (!ok) throw new Error(message);
}

function hash(text) {
  return 'sha256:' + createHash('sha256').update(text).digest('hex');
}

// Bounded canonical JSON subset. Reject proxies, getters, hidden properties,
// sparse arrays, custom prototypes, non-JSON numbers and ambiguous keys.
function snapshot(input) {
  let nodes = 0;
  let bytes = 0;
  const active = new Set();

  function charge(n) {
    bytes += n;
    requireValue(bytes <= 262144);
  }

  function string(s) {
    requireValue(s.length <= 65536 && s.isWellFormed());
    const encoded = JSON.stringify(s);
    charge(Buffer.byteLength(encoded));
    return encoded;
  }

  function visit(value, depth) {
    requireValue(++nodes <= 2048 && depth <= 16);

    if (typeof value === 'string') return string(value);

    if (value === null || typeof value === 'boolean' ||
        (Number.isSafeInteger(value) && !Object.is(value, -0))) {
      const encoded = JSON.stringify(value);
      charge(encoded.length);
      return encoded;
    }

    requireValue(typeof value === 'object' && !types.isProxy(value));
    requireValue(!active.has(value));
    active.add(value);

    const array = Array.isArray(value);
    const proto = Object.getPrototypeOf(value);
    requireValue(array ? proto === Array.prototype :
      proto === Object.prototype || proto === null);

    const keys = Reflect.ownKeys(value);
    requireValue(keys.length <= 257);

    function member(key) {
      const d = Object.getOwnPropertyDescriptor(value, key);
      requireValue(d && d.enumerable && Object.hasOwn(d, 'value'));
      return visit(d.value, depth + 1);
    }

    let encoded;
    if (array) {
      const length = Object.getOwnPropertyDescriptor(value, 'length').value;
      requireValue(length <= 256 && keys.length === length + 1);
      const parts = [];
      for (let i = 0; i < length; i++) parts.push(member(String(i)));
      charge(2 + Math.max(0, length - 1));
      encoded = '[' + parts.join(',') + ']';
    } else {
      requireValue(keys.length <= 256);
      for (const key of keys) {
        requireValue(typeof key === 'string' && key.length <= 256 &&
          !['__proto__', 'constructor', 'prototype'].includes(key));
      }
      const parts = keys.sort().map(key => string(key) + ':' + member(key));
      charge(2 + keys.length + Math.max(0, keys.length - 1));
      encoded = '{' + parts.join(',') + '}';
    }

    active.delete(value);
    return encoded;
  }

  function freeze(value) {
    if (value && typeof value === 'object') {
      for (const child of Object.values(value)) freeze(child);
      Object.freeze(value);
    }
    return value;
  }

  const text = visit(input, 0);
  return { value: freeze(JSON.parse(text)), digest: hash(text), text };
}

export function commitment(value) {
  return snapshot(value).digest;
}

function fields(value, required, optional = []) {
  requireValue(value !== null && typeof value === 'object' &&
    !Array.isArray(value));
  const allowed = [...required, ...optional];
  requireValue(Object.keys(value).every(k => allowed.includes(k)));
  requireValue(required.every(k => Object.hasOwn(value, k)));
}

function identifier(value) {
  requireValue(typeof value === 'string' &&
    value.trim().length > 0 && value.length <= 256);
}

function digest(value) {
  requireValue(typeof value === 'string' && HASH.test(value));
}

function validateQuote(q) {
  fields(q, ['x402Version', 'resource', 'accepts'], ['extensions']);
  requireValue(q.x402Version === 2);
  fields(q.resource, ['url', 'description']);
  identifier(q.resource.url);
  identifier(q.resource.description);
  requireValue(!/[\x00-\x20\x7f\\#]/.test(q.resource.url));
  requireValue(/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*synthetic\.invalid(?:[/?]|$)/i
    .test(q.resource.url));
  const url = new URL(q.resource.url);
  requireValue(url.protocol === 'https:' &&
    (url.hostname === 'synthetic.invalid' ||
      url.hostname.endsWith('.synthetic.invalid')) &&
    !url.username && !url.password && !url.port && !url.hash);
  requireValue(Array.isArray(q.accepts) && q.accepts.length === 1);

  const r = q.accepts[0];
  fields(r, [
    'scheme', 'network', 'asset', 'amount', 'payTo',
    'maxTimeoutSeconds', 'extra'
  ]);
  requireValue(r.scheme === 'exact' && r.network === 'synthetic:local');
  for (const value of [r.asset, r.payTo]) {
    requireValue(typeof value === 'string' &&
      /^synthetic-[A-Za-z0-9._-]{1,64}(?![\s\S])/.test(value));
  }
  requireValue(typeof r.amount === 'string' &&
    /^[1-9][0-9]{0,15}(?![\s\S])/.test(r.amount) &&
    Number.isSafeInteger(r.maxTimeoutSeconds) &&
    r.maxTimeoutSeconds >= 1 && r.maxTimeoutSeconds <= 300);
  fields(r.extra, []);
  if (Object.hasOwn(q, 'extensions')) fields(q.extensions, []);
}

function validateGrant(g) {
  fields(g, [
    'operationId', 'scope', 'method', 'requestDigest',
    'expiresAt', 'paymentRequired', 'selectedRequirements', 'prior'
  ]);
  identifier(g.operationId);
  identifier(g.scope);
  requireValue(typeof g.method === 'string' && /^[A-Z]{1,16}(?![\s\S])/.test(g.method));
  digest(g.requestDigest);
  requireValue(Number.isSafeInteger(g.expiresAt) && g.expiresAt > 0);
  validateQuote(g.paymentRequired);
  requireValue(commitment(g.selectedRequirements) ===
    commitment(g.paymentRequired.accepts[0]));

  const p = g.prior;
  fields(p, [
    'receiptId', 'requesterId', 'workerId', 'jobId',
    'observedDigest', 'criterion', 'evidenceExpiresAt'
  ]);
  digest(p.receiptId);
  digest(p.observedDigest);
  identifier(p.requesterId);
  identifier(p.workerId);
  identifier(p.jobId);
  requireValue(p.requesterId !== p.workerId);
  requireValue(Number.isSafeInteger(p.evidenceExpiresAt) &&
    p.evidenceExpiresAt > 0);
  fields(p.criterion, ['kind', 'expectedCurrency', 'expectedTicker']);
  requireValue(p.criterion.kind === 'report-fields-v1' &&
    typeof p.criterion.expectedCurrency === 'string' &&
    /^[A-Z]{3}$/.test(p.criterion.expectedCurrency) &&
    typeof p.criterion.expectedTicker === 'string' &&
    /^[A-Z]{1,10}$/.test(p.criterion.expectedTicker));
}

function checkKey(key) {
  requireValue(Buffer.isBuffer(key) && key.length === 32, 'Invalid audit key');
  return Buffer.from(key);
}

function header(seq, prev, scope) {
  return { version: 1, seq, prev, scope };
}

function journal(ownerKey, scope) {
  const key = checkKey(ownerKey);
  const records = [];
  let head = ZERO;

  function append(event) {
    requireValue(records.length < MAX_EVENTS, 'Audit full');
    const h = header(records.length + 1, head, scope);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(snapshot(h).text));
    const ciphertext = Buffer.concat([
      cipher.update(snapshot(event).text, 'utf8'), cipher.final()
    ]);
    const record = {
      ...h,
      nonce: nonce.toString('hex'),
      ciphertext: ciphertext.toString('hex'),
      tag: cipher.getAuthTag().toString('hex')
    };
    const next = commitment(record);
    records.push(Object.freeze(record));
    head = next;
  }

  return {
    append,
    exportAudit: () => ({
      records: records.map(r => ({ ...r })),
      head
    })
  };
}

// The expected head and scope must come from trusted independent storage.
// An attacker-controlled head cannot establish completeness.
export function openAudit({ key, scope, records, expectedHead }) {
  const secret = checkKey(key);
  identifier(scope);
  digest(expectedHead);
  const scopeHash = commitment(scope);
  const copy = snapshot(records).value;
  requireValue(Array.isArray(copy) && copy.length <= MAX_EVENTS);

  let prev = ZERO;
  const events = [];
  const nonces = new Set();

  for (const [i, r] of copy.entries()) {
    fields(r, [
      'version', 'seq', 'prev', 'scope', 'nonce', 'ciphertext', 'tag'
    ]);
    requireValue(r.version === 1 && r.seq === i + 1 &&
      r.prev === prev && r.scope === scopeHash, 'Audit chain mismatch');
    requireValue(typeof r.nonce === 'string' && /^[0-9a-f]{24}$/.test(r.nonce));
    requireValue(typeof r.tag === 'string' && /^[0-9a-f]{32}$/.test(r.tag));
    requireValue(typeof r.ciphertext === 'string' &&
      /^(?:[0-9a-f]{2})+$/.test(r.ciphertext));
    requireValue(!nonces.has(r.nonce));
    nonces.add(r.nonce);

    const decipher = createDecipheriv(
      'aes-256-gcm', secret, Buffer.from(r.nonce, 'hex')
    );
    decipher.setAAD(Buffer.from(snapshot(header(r.seq, prev, scopeHash)).text));
    decipher.setAuthTag(Buffer.from(r.tag, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(r.ciphertext, 'hex')), decipher.final()
    ]).toString('utf8');
    const event = snapshot(JSON.parse(plaintext));
    requireValue(event.text === plaintext);
    events.push(event.value);
    prev = commitment(r);
  }

  requireValue(prev === expectedHead, 'Audit head mismatch');
  return Object.freeze(events);
}

// One instance owns one operation. IDs are consumed process-locally within
// this module instance, including denied and uncertain operations.
// No persistence, cross-process exclusion or rollback recovery is implied.
export function createGuard({
  x402Client, grant, key, clock = Date.now
}) {
  requireValue(typeof x402Client === 'function' && typeof clock === 'function');
  const owner = snapshot(grant);
  const g = owner.value;
  validateGrant(g);

  const id = commitment(g.operationId);
  const audit = journal(key, commitment(g.scope));
  const expectedQuote = commitment(g.paymentRequired);
  const expectedSelection = commitment(g.selectedRequirements);
  requireValue(!issued.has(id), 'Operation already issued');
  requireValue(issued.size < MAX_ISSUED, 'Local operation admission full');
  issued.add(id); // Reserve before calling the trusted SDK constructor.
  const client = new x402Client();

  let state = 'ACTIVE';
  let calls = 0;
  let attempt = null;
  let result = null;
  let afterSeen = false;
  let responseSeen = false;
  let responsePending = false;
  let lastTime = -1;

  function fresh() {
    const now = clock();
    requireValue(Number.isSafeInteger(now) && now >= 0 && now >= lastTime);
    lastTime = now;
    requireValue(now < g.expiresAt && now < g.prior.evidenceExpiresAt);
  }

  function record(event, reason, next) {
    audit.append({
      event, reason, state: next,
      operation: id,
      grant: owner.digest,
      request: g.requestDigest,
      expectedQuote,
      expectedObservation: g.prior.observedDigest,
      quote: attempt?.quote?.digest ?? null,
      evidence: attempt?.evidence?.digest ?? null,
      observation: attempt?.observation ?? null
    });
    state = next;
  }

  function stop(next, reason) {
    if (state === 'QUARANTINED' || state === 'UNKNOWN') return;
    try {
      record(next === 'UNKNOWN' ? 'unknown' : 'denial', reason, next);
    } catch {
      state = next;
    }
  }

  function matchesPayload(payload) {
    // Native x402 2.35.0 returns an enumerable optional extensions: undefined.
    // Omit only that known SDK output field; never normalize incoming evidence
    // or accept other non-JSON members.
    let normalized = payload;
    if (payload && typeof payload === 'object' && !types.isProxy(payload)) {
      const d = Object.getOwnPropertyDescriptor(payload, 'extensions');
      if (d?.enumerable && Object.hasOwn(d, 'value') && d.value === undefined) {
        requireValue(Object.getPrototypeOf(payload) === Object.prototype ||
          Object.getPrototypeOf(payload) === null);
        const keys = Reflect.ownKeys(payload);
        requireValue(keys.length <= 256);
        normalized = Object.create(null);
        for (const key of keys) {
          if (key !== 'extensions') {
            Object.defineProperty(normalized, key,
              Object.getOwnPropertyDescriptor(payload, key));
          }
        }
      }
    }
    const p = snapshot(normalized);
    fields(p.value, ['x402Version', 'payload', 'accepted', 'resource'],
      ['extensions']);
    requireValue(p.value.x402Version === 2 &&
      commitment(p.value.accepted) === expectedSelection &&
      commitment(p.value.resource) === commitment(g.paymentRequired.resource));
    fields(p.value.payload, ['synthetic']);
    requireValue(p.value.payload.synthetic === 'NO_PAYMENT');
    if (Object.hasOwn(p.value, 'extensions')) fields(p.value.extensions, []);
    return p;
  }

  client.register('synthetic:local', {
    scheme: 'exact',
    async createPaymentPayload(version, requirements) {
      requireValue(state === 'RESERVED' && calls === 0 &&
        version === 2 && commitment(requirements) === expectedSelection);
      fresh();
      calls++;
      return {
        x402Version: version,
        payload: { synthetic: 'NO_PAYMENT' }
      };
    }
  });

  // Disabled exclusively on this isolated, nonpayment synthetic client.
  client.setSpendControls(false);

  client.onBeforePaymentCreation(async ({
    paymentRequired, selectedRequirements
  }) => {
    try {
      requireValue(state === 'CHECKING' && attempt !== null);
      requireValue(attempt.quote.digest === expectedQuote &&
        commitment(paymentRequired) === expectedQuote &&
        commitment(selectedRequirements) === expectedSelection);
      fresh();

      const { receipt, observed } = attempt.evidence.value;
      const p = g.prior;
      requireValue(receipt.receiptId === p.receiptId &&
        receipt.agentA.id === p.requesterId &&
        receipt.agentB.id === p.workerId &&
        receipt.jobId === p.jobId &&
        attempt.observation === p.observedDigest);

      // checkAcceptance performs the second and final verification internally.
      requireValue(verifyDelivery(receipt, observed).verdict ===
        'weighs-against-claim');
      requireValue(checkAcceptance(receipt, observed, p.criterion) ===
        'satisfied');

      fresh();
      requireValue(state === 'CHECKING');
      // No await between authorization, journal commit and reservation.
      record('reserve', 'owner-grant-and-prior-evidence', 'RESERVED');
    } catch {
      stop('QUARANTINED', 'authorization-denied');
      return { abort: true, reason: 'Synthetic authorization denied' };
    }
  });

  client.onAfterPaymentCreation(async ({
    paymentRequired, selectedRequirements, paymentPayload
  }) => {
    requireValue(state === 'RESERVED' && calls === 1 && !afterSeen);
    requireValue(commitment(paymentRequired) === expectedQuote &&
      commitment(selectedRequirements) === expectedSelection);
    matchesPayload(paymentPayload);
    afterSeen = true;
  });

  client.onPaymentResponse(async ctx => {
    requireValue(responsePending && state === 'CREATED' && !responseSeen);
    responseSeen = true;
    requireValue(commitment(ctx.paymentPayload) === result.digest &&
      commitment(ctx.requirements) === expectedSelection &&
      commitment(ctx.paymentRequired) === expectedQuote);

    if (ctx.error != null || ctx.delivered !== true) {
      stop('UNKNOWN', 'response-uncertain');
    } else {
      record('synthetic-result', 'response-observed-only', 'OBSERVED');
    }
    // Deliberately no recovered:true. Observation is not settlement proof.
  });

  async function createPaymentPayload(paymentRequired, evidence) {
    requireValue(state === 'ACTIVE', 'Operation blocked');
    state = 'CHECKING'; // Acquire synchronously before snapshots or callbacks.
    attempt = {};
    try {
      attempt.quote = snapshot(paymentRequired);
      attempt.evidence = snapshot(evidence);
      fields(attempt.evidence.value, ['receipt', 'observed']);
      attempt.observation = commitment(attempt.evidence.value.observed);
      record('attempt', 'synthetic-request', 'CHECKING');
      fresh();

      // Native SDK selection and creation, using the immutable snapshot.
      const payload = await client.createPaymentPayload(attempt.quote.value);
      requireValue(state === 'RESERVED' && afterSeen && calls === 1);
      result = matchesPayload(payload);
      record('synthetic-result', 'no-payment-created', 'CREATED');
      return result.value;
    } catch (error) {
      if (state === 'RESERVED' || calls !== 0) {
        stop('UNKNOWN', 'creation-uncertain');
      } else {
        stop('QUARANTINED', 'invalid-input-or-native-rejection');
      }
      if (error instanceof Error &&
          error.message.includes('Payment creation aborted')) {
        throw new Error('Payment creation aborted: synthetic authorization denied');
      }
      throw new Error(state === 'UNKNOWN' ?
        'Synthetic creation outcome unknown' : 'Synthetic operation denied');
    } finally {
      attempt = attempt && {
        quote: attempt.quote && { digest: attempt.quote.digest },
        evidence: attempt.evidence && { digest: attempt.evidence.digest },
        observation: attempt.observation
      };
    }
  }

  // Only the trusted local host reports delivery or loss. No network calls.
  async function handlePaymentResponse(delivered) {
    requireValue(state === 'CREATED' && !responsePending, 'Operation blocked');
    responsePending = true;
    try {
      requireValue(typeof delivered === 'boolean');
      await client.handlePaymentResponse({
        paymentPayload: result.value,
        requirements: g.selectedRequirements,
        paymentRequired: g.paymentRequired,
        delivered,
        settleResponse: undefined,
        error: delivered ? undefined : new Error('Synthetic response lost')
      });
      requireValue(responseSeen && ['UNKNOWN', 'OBSERVED'].includes(state));
    } catch {
      stop('UNKNOWN', 'response-handler-uncertain');
      throw new Error('Synthetic response outcome unknown');
    } finally {
      responsePending = false;
    }
  }

  return Object.freeze({
    createPaymentPayload,
    handlePaymentResponse,
    inspect: () => Object.freeze({
      state, schemeCalls: calls, responseHookSeen: responseSeen,
      operationCommitment: id
    }),
    exportAudit: audit.exportAudit
  });
}
