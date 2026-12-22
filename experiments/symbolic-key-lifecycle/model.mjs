const POLICIES = Object.freeze(['static', 'simultaneous', 'staggered']);
const ENUMERATION_EPOCHS = 6;
const MAX_EPOCHS = 128;

function validatePolicy(policy) {
  if (typeof policy !== 'string' || !POLICIES.includes(policy)) {
    throw new TypeError('Unknown symbolic policy');
  }
}

function validateEpochs(epochs) {
  if (!Number.isSafeInteger(epochs) || epochs < 1 || epochs > MAX_EPOCHS) {
    throw new RangeError('Epoch count must be an integer from 1 through 128');
  }
}

// Independent Boolean implementation for exhaustive enumeration.
function evaluate(policy, schedule) {
  let a = false;
  let b = false;
  let everBoth = false;

  for (let epoch = 0; epoch < ENUMERATION_EPOCHS; epoch++) {
    if (epoch > 0) {
      switch (policy) {
        case 'static':
          break;
        case 'simultaneous':
          a = false;
          b = false;
          break;
        case 'staggered':
          if (epoch % 2 === 1) a = false;
          else b = false;
          break;
        default:
          throw new TypeError('Unknown symbolic policy');
      }
    }

    const label = schedule % 3;
    schedule = Math.floor(schedule / 3);
    a ||= label === 1;
    b ||= label === 2;
    everBoth ||= a && b;
  }

  return everBoth;
}

// Preserve the original six-epoch Number-valued interface.
export function summarize() {
  const total = 3 ** ENUMERATION_EPOCHS;
  return Object.fromEntries(POLICIES.map(policy => {
    validatePolicy(policy);
    let everBoth = 0;
    for (let schedule = 0; schedule < total; schedule++) {
      if (evaluate(policy, schedule)) everBoth++;
    }
    return [policy, { total, everBoth, neverBoth: total - everBoth }];
  }));
}

// Inclusion-exclusion, independent of both transition implementations.
export function staticClosedForm(epochs) {
  validateEpochs(epochs);
  const n = BigInt(epochs);
  const total = 3n ** n;
  const neverBoth = 2n * (2n ** n) - 1n;
  return { total, everBoth: total - neverBoth, neverBoth };
}

// State bits 0 and 1 encode current A and B labels.
// Bit 2 records whether both labels have ever coincided.
const A = 1;
const B = 2;
const BOTH = A | B;
const EVER = 4;
const EVENTS = Object.freeze([0, A, B]);

function retentionMask(policy, epoch) {
  if (epoch === 1) return BOTH;
  switch (policy) {
    case 'static': return BOTH;
    case 'simultaneous': return 0;
    case 'staggered': return epoch % 2 === 0 ? B : A;
    default: throw new TypeError('Unknown symbolic policy');
  }
}

// Pure bounded library function. No external schedules are accepted.
export function countHistories(policy, epochs) {
  validatePolicy(policy);
  validateEpochs(epochs);

  let counts = Array(8).fill(0n);
  counts[0] = 1n;

  for (let epoch = 1; epoch <= epochs; epoch++) {
    const next = Array(8).fill(0n);
    const retain = retentionMask(policy, epoch);

    for (let state = 0; state < counts.length; state++) {
      const weight = counts[state];
      if (weight === 0n) continue;
      const retained = state & retain;
      const historical = state & EVER;

      for (const event of EVENTS) {
        const current = retained | event;
        const target = current | historical | (current === BOTH ? EVER : 0);
        next[target] += weight;
      }
    }
    counts = next;
  }

  let everBoth = 0n;
  let neverBoth = 0n;
  for (let state = 0; state < counts.length; state++) {
    if ((state & EVER) !== 0) everBoth += counts[state];
    else neverBoth += counts[state];
  }
  return { total: everBoth + neverBoth, everBoth, neverBoth };
}

export function freshnessExamples() {
  const fresh = (replacedA, replacedB) => replacedA && replacedB;
  return {
    unchanged: fresh(false, false),
    contextOnly: fresh(false, false),
    onlyA: fresh(true, false),
    onlyB: fresh(false, true),
    bothIndependent: fresh(true, true)
  };
}
