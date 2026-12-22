import { createPublicKey, sign, verify } from 'node:crypto';
import { types } from 'node:util';
import { ed25519 } from '@noble/curves/ed25519.js';
import { committee, publicHex, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';

export const DOMAIN = 'astra.certified-key-release.generation.v1';
export const LIMIT = 32;
const DEPLOYMENT = 'astra-certified-key-release-local-v1';
const WORK = 'generation-authorization-pilot-v1';
const HEX = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const ED = '302a300506032b6570032100';
const X = '302a300506032b656e032100';
const roles = ['p0', 'p1'];
const header = ['config', 'deployment', 'workId', 'epoch', 'previous',
  'commitment', 'ciphertext', 'evidence'];
const fields = ['domain', 'deployment', 'workId', 'owner', 'policy',
  'generation', 'previous', 'context', 'challenge', 'p0', 'p1'];

function check(ok, reason) {
  if (!ok) throw new Error(reason);
}

function match(value, pattern, reason) {
  check(typeof value === 'string' && pattern.test(value), reason);
  return value;
}

function record(value, names) {
  check(value && typeof value === 'object' && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === names.length, 'invalid record');
  const result = {};
  for (const name of names) {
    const d = Object.getOwnPropertyDescriptor(value, name);
    check(d && d.enumerable && 'value' in d, 'invalid field');
    result[name] = d.value;
  }
  return result;
}

function list(value, max, copy) {
  check(Array.isArray(value) && !types.isProxy(value) &&
    Object.getPrototypeOf(value) === Array.prototype && value.length <= max &&
    Reflect.ownKeys(value).length === value.length + 1, 'invalid list');
  return Array.from({ length: value.length }, (_, i) => {
    const d = Object.getOwnPropertyDescriptor(value, String(i));
    check(d && d.enumerable && 'value' in d, 'invalid list entry');
    return copy(d.value);
  });
}

function freeze(value) {
  if (value && typeof value === 'object') {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}

const encode = (tag, ...values) => Buffer.from(JSON.stringify([DOMAIN, tag, ...values]));
const hash = (tag, ...values) => sha256(encode(tag, ...values));
const digest = value => match(value, HEX, 'invalid digest');
const signature = value => match(value, SIG, 'invalid signature encoding');

function spki(value, prefix, type) {
  check(typeof value === 'string' && value.startsWith(prefix) &&
    HEX.test(value.slice(prefix.length)), 'invalid SPKI');
  const key = createPublicKey({ key: Buffer.from(value, 'hex'), format: 'der', type: 'spki' });
  check(key.asymmetricKeyType === type &&
    key.export({ format: 'der', type: 'spki' }).toString('hex') === value,
    'noncanonical SPKI');
  return key;
}

// Public point validation only. Reject identity, torsion and noncanonical encodings.
function signingKey(value) {
  const key = spki(value, ED, 'ed25519');
  const raw = value.slice(ED.length);
  const point = ed25519.Point.fromHex(raw, false);
  check(point.toHex() === raw && !point.is0() && point.isTorsionFree(),
    'invalid signing point');
  return key;
}

function transportKey(value) {
  spki(value, X, 'x25519');
  const raw = value.slice(X.length);
  const u = BigInt('0x' + Buffer.from(raw, 'hex').reverse().toString('hex'));
  const F = ed25519.Point.Fp;
  check(u < F.ORDER && u !== F.ORDER - 1n, 'invalid transport coordinate');
  // Require a canonical main-curve, prime-subgroup Montgomery public point.
  const y = F.mul(F.sub(u, 1n), F.inv(F.add(u, 1n)));
  const bytes = Buffer.from(y.toString(16).padStart(64, '0'), 'hex').reverse();
  const point = ed25519.Point.fromHex(bytes.toString('hex'), false);
  check(!point.is0() && point.isTorsionFree(), 'invalid transport point');
}

function checkpoint(value) {
  const p = record(value, ['epoch', 'digest']);
  check(Number.isSafeInteger(p.epoch) && p.epoch >= 0 && p.epoch <= LIMIT &&
    !Object.is(p.epoch, -0), 'invalid checkpoint epoch');
  digest(p.digest);
  return p;
}

function registration(value, role) {
  const r = record(value, ['role', 'label', 'signing', 'transport']);
  check(r.role === role, 'wrong proxy role');
  digest(r.label);
  signingKey(r.signing);
  transportKey(r.transport);
  return r;
}

function manifest(value) {
  const m = record(value, fields);
  check(m.domain === DOMAIN && m.deployment === DEPLOYMENT && m.workId === WORK,
    'wrong domain or work');
  check(Number.isSafeInteger(m.generation) && m.generation >= 1 &&
    m.generation <= LIMIT, 'invalid generation');
  for (const name of ['policy', 'previous', 'context', 'challenge']) digest(m[name]);
  signingKey(m.owner);
  for (const role of roles) m[role] = registration(m[role], role);
  return m;
}

function enrollment(value) {
  const e = record(value, ['manifest', 'proofs']);
  e.manifest = manifest(e.manifest);
  e.proofs = record(e.proofs, roles);
  for (const role of roles) signature(e.proofs[role]);
  return e;
}

function authorization(value) {
  const a = record(value, ['proposal', 'ownerSignature']);
  a.proposal = record(a.proposal, header);
  signature(a.ownerSignature);
  return a;
}

function packageCopy(value) {
  const p = record(value, ['enrollment', 'certificate']);
  p.enrollment = enrollment(p.enrollment);
  const c = record(p.certificate, ['authorization', 'votes']);
  c.authorization = authorization(c.authorization);
  c.votes = list(c.votes, 3, v => {
    const vote = record(v, ['id', 'signature']);
    match(vote.id, /^v[0-3]$/, 'invalid voter');
    signature(vote.signature);
    return vote;
  });
  p.certificate = c;
  return p;
}

const popBytes = (m, role) => encode('possession', role, m);

export function prove(privateKey, role, input) {
  check(roles.includes(role), 'invalid role');
  const m = manifest(input);
  check(privateKey?.type === 'private' && publicHex(privateKey) === m[role].signing,
    'wrong proxy signer');
  return sign(null, popBytes(m, role), privateKey).toString('hex');
}

export function generation(root) {
  const pins = record(root, ['owner', 'voters']);
  signingKey(pins.owner);
  pins.voters = list(pins.voters, 4, value => {
    const v = record(value, ['id', 'key']);
    match(v.id, /^v[0-3]$/, 'invalid validator identity');
    signingKey(v.key);
    return v;
  }).sort((a, b) => a.id.localeCompare(b.id));
  check(pins.voters.length === 4 && pins.voters.every((v, i) => v.id === `v${i}`),
    'invalid validator roster');
  freeze(pins);
  const policy = hash('root-policy', DEPLOYMENT, WORK, pins.owner, pins.voters, 3, LIMIT);
  const genesis = hash('genesis', policy);
  const c = committee({ deployment: DEPLOYMENT, workId: WORK, owner: pins.owner,
    voters: pins.voters, seed: policy, genesis });
  const baseKeys = [pins.owner, ...pins.voters.map(v => v.key)];

  function freshState() {
    return { keys: new Set(baseKeys), labels: new Set(), contexts: new Set(), challenges: new Set() };
  }

  function reserve(set, value) {
    check(!set.has(value), 'reused identity or generation value');
    set.add(value);
  }

  function validateManifest(m, tip, state) {
    check(m.owner === pins.owner && m.policy === policy, 'wrong policy anchor');
    check(m.generation === tip.epoch + 1 && m.previous === tip.digest,
      'wrong generation or predecessor');
    reserve(state.contexts, m.context);
    reserve(state.challenges, m.challenge);
    for (const role of roles) {
      const r = m[role];
      reserve(state.keys, r.signing);
      reserve(state.keys, r.transport);
      reserve(state.labels, r.label);
    }
  }

  function inspect(e, tip, state) {
    const m = e.manifest;
    validateManifest(m, tip, state);
    for (const role of roles) {
      check(verify(null, popBytes(m, role), signingKey(m[role].signing),
        Buffer.from(e.proofs[role], 'hex')), 'invalid possession proof');
    }
    return { config: c.config, deployment: DEPLOYMENT, workId: WORK,
      epoch: m.generation, previous: tip.digest, commitment: policy,
      ciphertext: hash('manifest', m), evidence: hash('proofs', e.proofs) };
  }

  function compare(actual, expected) {
    check(header.every(k => actual[k] === expected[k]), 'proposal mismatch');
    return c.digest(actual);
  }

  function history(input, expected) {
    const pin = checkpoint(expected);
    const chain = list(input, LIMIT, packageCopy);
    check(chain.length === pin.epoch, 'checkpoint length mismatch');
    const state = freshState();
    const certs = [];
    let tip = c.genesis;
    for (const item of chain) {
      const proposal = inspect(item.enrollment, tip, state);
      const cert = item.certificate;
      const h = compare(cert.authorization.proposal, proposal);
      check(c.verifyCertificate(cert) === h, 'certificate mismatch');
      certs.push(cert);
      tip = { epoch: proposal.epoch, digest: h };
    }
    c.history(certs, pin);
    return { tip, certs, state };
  }

  function prepare(chain, expected, input) {
    const { tip, state } = history(chain, expected);
    const data = record(input, ['context', 'challenge', 'p0', 'p1']);
    const m = manifest({ domain: DOMAIN, deployment: DEPLOYMENT, workId: WORK,
      owner: pins.owner, policy, generation: tip.epoch + 1, previous: tip.digest, ...data });
    validateManifest(m, tip, state);
    return freeze(m);
  }

  function authorize(key, chain, expected, input) {
    const { tip, state } = history(chain, expected);
    const e = enrollment(input);
    const p = inspect(e, tip, state);
    const a = c.authorize(key, tip, p.ciphertext, p.evidence);
    compare(a.proposal, p);
    return freeze({ enrollment: e, authorization: a });
  }

  function replica(path, id, key, mode) {
    const r = c.replica(path, id, key, mode);
    function vote(chain, expected, input) {
      const { tip, certs, state } = history(chain, expected);
      const candidate = record(input, ['enrollment', 'authorization']);
      const e = enrollment(candidate.enrollment);
      const a = authorization(candidate.authorization);
      compare(a.proposal, inspect(e, tip, state));
      return freeze(r.vote(a, certs, tip));
    }
    function observe(chain, expected) {
      const { tip, certs } = history(chain, expected);
      return freeze(r.observe(certs, tip));
    }
    return Object.freeze({ vote, observe, close: r.close });
  }

  function verifyHistory(chain, expected) {
    return freeze(history(chain, expected).tip);
  }

  function candidateTip(chain, expected, input) {
    const { tip, state } = history(chain, expected);
    const p = inspect(enrollment(input), tip, state);
    return freeze({ epoch: p.epoch, digest: c.digest(p) });
  }

  return Object.freeze({ policy, genesis: c.genesis, prepare, authorize,
    candidateTip, replica, verifyHistory });
}
