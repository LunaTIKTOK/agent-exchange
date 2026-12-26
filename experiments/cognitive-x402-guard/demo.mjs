// demo.mjs
// Node 24+: set X402_SDK_PACKAGE to the absolute installed
// @x402/core/package.json path, then run node demo.mjs.
// No downloads, networking, wallet, transaction signing or live payment.

import { createRequire } from 'node:module';
import { readFileSync, realpathSync, existsSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomBytes, randomUUID } from 'node:crypto';
import { createGuard, commitment } from './guard.mjs';
import {
  verifyDelivery, checkAcceptance
} from '../inam-delivery-interop/verifier.mjs';

function ensure(ok, message) {
  if (!ok) throw new Error(message);
}

function readJSON(file) {
  return JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
}

export async function loadSDK() {
  const supplied = process.env.X402_SDK_PACKAGE;
  ensure(supplied && isAbsolute(supplied),
    'X402_SDK_PACKAGE must be an absolute package.json path');

  const manifestPath = realpathSync(supplied);
  const manifest = readJSON(manifestPath);
  ensure(manifest.name === '@x402/core' && manifest.version === '2.35.0',
    'Expected installed @x402/core 2.35.0');

  const require = createRequire(pathToFileURL(manifestPath));
  const entry = realpathSync(require.resolve('@x402/core/client'));
  let dir = dirname(entry);
  let found = false;

  for (;;) {
    const candidate = join(dir, 'package.json');
    if (existsSync(candidate)) {
      const pkg = readJSON(candidate);
      if (pkg.name === '@x402/core') {
        ensure(pkg.version === '2.35.0' &&
          realpathSync(candidate) === manifestPath,
        'Resolved SDK package does not match the supplied manifest');
        found = true;
        break;
      }
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  ensure(found, 'Could not verify resolved SDK package');
  const sdk = await import(pathToFileURL(entry).href);
  const x402Client = sdk.x402Client ?? sdk.default?.x402Client;
  ensure(typeof x402Client === 'function', 'Missing native x402Client export');
  return x402Client;
}

const criterion = Object.freeze({
  kind: 'report-fields-v1',
  expectedCurrency: 'USD',
  expectedTicker: 'ACME'
});

// This local fixture file is the trusted synthetic enrollment source.
// Runtime evidence is a separate copy. Never enroll from an incoming quote
// or untrusted evidence. A real owner would provision independent pins.
export function trustedFixture() {
  const root = readJSON(
    new URL('../inam-delivery-interop/vectors.json', import.meta.url)
  );

  function findVector(value) {
    if (!value || typeof value !== 'object') return undefined;
    if (Object.values(value).includes('VALID-COUNTERSIGNED')) return value;
    if (Object.hasOwn(value, 'VALID-COUNTERSIGNED')) {
      return value['VALID-COUNTERSIGNED'];
    }
    for (const child of Object.values(value)) {
      const found = findVector(child);
      if (found) return found;
    }
  }

  const vector = findVector(root);
  ensure(vector, 'Missing VALID-COUNTERSIGNED fixture');

  const receipt = vector.receipt ?? vector.input?.receipt ??
    vector.evidence?.receipt ?? vector.deliveryReceipt;
  const observed = vector.observed ?? vector.input?.observed ??
    vector.evidence?.observed ?? root.observed;

  ensure(receipt && observed, 'Missing fixture receipt or observation');
  ensure(verifyDelivery(receipt, observed).verdict === 'weighs-against-claim',
    'Trusted fixture did not verify');
  ensure(checkAcceptance(receipt, observed, criterion) === 'satisfied',
    'Trusted fixture did not satisfy the independent buyer criterion');

  return structuredClone({ receipt, observed });
}

export function quote() {
  return {
    x402Version: 2,
    resource: {
      url: 'https://synthetic.invalid/report',
      description: 'synthetic'
    },
    accepts: [{
      scheme: 'exact',
      network: 'synthetic:local',
      asset: 'synthetic-asset',
      amount: '7',
      payTo: 'synthetic-payee',
      maxTimeoutSeconds: 30,
      extra: {}
    }]
  };
}

export function ownerGrant(enrolled, operationId, now) {
  const paymentRequired = quote();
  const { receipt, observed } = enrolled;

  return {
    operationId,
    scope: 'synthetic-report-local',
    method: 'POST',
    // Declared future request only. The SDK hook cannot authenticate HTTP.
    requestDigest: commitment({
      method: 'POST',
      url: 'https://synthetic.invalid/report',
      body: '{"report":"synthetic"}'
    }),
    expiresAt: now + 60000,
    paymentRequired,
    selectedRequirements: structuredClone(paymentRequired.accepts[0]),
    prior: {
      receiptId: receipt.receiptId,
      requesterId: receipt.agentA.id,
      workerId: receipt.agentB.id,
      jobId: receipt.jobId,
      observedDigest: commitment(observed),
      criterion: { ...criterion },
      // Owner-defined validity of the historical evidence for this grant.
      // This does not imply that the historical delivery just occurred.
      evidenceExpiresAt: now + 60000
    }
  };
}

export async function baseline(x402Client, paymentRequired) {
  const client = new x402Client();
  let calls = 0;

  client.register('synthetic:local', {
    scheme: 'exact',
    async createPaymentPayload(version, requirements) {
      calls++;
      return {
        x402Version: version,
        payload: { synthetic: 'NO_PAYMENT' }
      };
    }
  });
  client.setSpendControls(false);
  const payload = await client.createPaymentPayload(paymentRequired);
  return {
    calls,
    pass: payload.payload.synthetic === 'NO_PAYMENT' &&
      payload.accepted.amount === paymentRequired.accepts[0].amount
  };
}

async function main() {
  const x402Client = await loadSDK();
  const enrolled = trustedFixture();

  function provision() {
    const grant = ownerGrant(enrolled, randomUUID(), Date.now());
    return createGuard({ x402Client, grant, key: randomBytes(32) });
  }

  const manipulated = quote();
  manipulated.accepts[0].amount = '8';
  const unguarded = await baseline(x402Client, manipulated);

  const good = provision();
  const payload = await good.createPaymentPayload(
    quote(), structuredClone(enrolled)
  );
  const guarded = {
    pass: payload.payload.synthetic === 'NO_PAYMENT' &&
      good.inspect().state === 'CREATED',
    calls: good.inspect().schemeCalls
  };

  async function exerciseDenial(q, evidence) {
    const guard = provision();
    let denied = false;
    try {
      await guard.createPaymentPayload(q, evidence);
    } catch {
      denied = true;
    }
    return {
      denied: denied && guard.inspect().state === 'QUARANTINED',
      calls: guard.inspect().schemeCalls
    };
  }

  const quoteDenied = await exerciseDenial(
    manipulated, structuredClone(enrolled)
  );
  const badEvidence = structuredClone(enrolled);
  badEvidence.observed.response.body += ' ';
  const evidenceDenied = await exerciseDenial(quote(), badEvidence);

  await good.handlePaymentResponse(false).catch(() => {});
  let blocked = false;
  try {
    await good.createPaymentPayload(quote(), structuredClone(enrolled));
  } catch {
    blocked = true;
  }

  const status = good.inspect();
  const { records } = good.exportAudit();
  const uncertainty = {
    state: status.state,
    responseHookSeen: status.responseHookSeen,
    blocked,
    calls: status.schemeCalls
  };

  ensure(unguarded.pass && unguarded.calls === 1 &&
    guarded.pass && guarded.calls === 1 &&
    quoteDenied.denied && quoteDenied.calls === 0 &&
    evidenceDenied.denied && evidenceDenied.calls === 0 &&
    uncertainty.state === 'UNKNOWN' && uncertainty.responseHookSeen &&
    uncertainty.blocked && uncertainty.calls === 1,
  'Synthetic demonstration invariant failed');

  console.log(JSON.stringify({
    mode: 'local-synthetic-no-payment',
    baseline: unguarded,
    guarded,
    quoteDenied,
    evidenceDenied,
    uncertainty,
    audit: {
      algorithm: 'AES-256-GCM',
      records: records.length,
      nonceBytes: 12,
      tagBytes: 16,
      chained: true
    }
  }, null, 2));
}

if (process.argv[1] &&
    import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main();
}
