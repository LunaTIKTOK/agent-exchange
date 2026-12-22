// SPDX-License-Identifier: MIT
import { createHash, randomBytes, sign, verify as checkSignature,
  createCipheriv, createDecipheriv, timingSafeEqual, KeyObject,
  createPublicKey } from 'node:crypto';

export const AES = 'AES-256-GCM';
export const CHACHA = 'ChaCha20-Poly1305';
export const MAX_CONTENT = 65536;
export const MAX_EPOCHS = 16;
const ZERO = '00'.repeat(32);
const algorithms = new Map([[AES, 'aes-256-gcm'], [CHACHA, 'chacha20-poly1305']]);

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

function record(value, fields) {
  requireThat(value !== null && typeof value === 'object' &&
    Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === fields.length &&
    fields.every(k => Object.hasOwn(value, k)), 'invalid record');
}

function hex(value, bytes) {
  requireThat(typeof value === 'string' && value.length === bytes * 2 &&
    !/[^0-9a-f]/.test(value), 'invalid canonical hex');
  return Buffer.from(value, 'hex');
}

function workId(value) {
  requireThat(typeof value === 'string' && value.length >= 1 &&
    value.length <= 128 && !/[^A-Za-z0-9._-]/.test(value), 'invalid work ID');
}

function key(value, type) {
  requireThat(value instanceof KeyObject && value.type === type &&
    value.asymmetricKeyType === 'ed25519', 'expected Ed25519 ' + type + ' key');
  return value;
}

function secret(value) {
  requireThat(Buffer.isBuffer(value) && value.length === 32, 'invalid encryption key');
  return value;
}

export function fingerprint(publicKey) {
  const der = key(publicKey, 'public').export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex');
}

// All protocol preimages are ordered arrays of validated ASCII scalars.
function bytes(domain, ...values) {
  return Buffer.from(JSON.stringify(['SWE/1/' + domain, ...values]), 'utf8');
}
function hash(domain, ...values) {
  return createHash('sha256').update(bytes(domain, ...values)).digest('hex');
}
function signed(privateKey, domain, values) {
  return sign(null, bytes(domain, ...values), key(privateKey, 'private')).toString('hex');
}
function authenticate(publicKey, domain, values, signature) {
  requireThat(checkSignature(null, bytes(domain, ...values), key(publicKey, 'public'),
    hex(signature, 64)), 'invalid ' + domain + ' signature');
}
function mandateFields(m) { return [m.workId, m.owner, m.agent]; }
function mandateDigest(m) { return hash('signed-mandate', ...mandateFields(m), m.signature); }
function manifestFields(m) { return [m.workId, m.mandateDigest, m.commitment]; }
function manifestDigest(m) { return hash('signed-manifest', ...manifestFields(m), m.signature); }
function headerFields(h) { return [h.workId, h.manifestDigest, h.sequence, h.previous, h.suite]; }
function signingFields(h) { return [...headerFields(h), h.payloadDigest]; }
function headDigest(h) { return hash('signed-head', ...signingFields(h), h.signature); }
function payloadDigest(p) { return hash('payload', p.nonce, p.ciphertext, p.tag); }
function commitment(salt, content) {
  return hash('content', salt.toString('hex'), content.toString('hex'));
}
function transition(previous, next) {
  requireThat(algorithms.has(next), 'unsupported suite');
  requireThat(previous === undefined ? next === AES :
    previous === AES || next === CHACHA, 'forbidden suite transition');
}
function anchors(trust) {
  record(trust, ['workId', 'owner', 'agent']);
  workId(trust.workId);
  return [fingerprint(trust.owner), fingerprint(trust.agent)];
}
function matches(privateKey, publicKey) {
  requireThat(createPublicKey(key(privateKey, 'private')).equals(publicKey), 'signing key mismatch');
}

export function verify(bundle, trust, expectedHead) {
  const [owner, agent] = anchors(trust);
  if (expectedHead !== undefined) hex(expectedHead, 32);
  record(bundle, ['mandate', 'manifest', 'headers', 'payload']);
  const { mandate: m, manifest: f, headers, payload: p } = bundle;
  requireThat(Array.isArray(headers) && headers.length > 0 &&
    headers.length <= MAX_EPOCHS && Object.keys(headers).length === headers.length,
    'invalid epoch count');
  record(m, ['workId', 'owner', 'agent', 'signature']);
  workId(m.workId);
  hex(m.owner, 32); hex(m.agent, 32);
  requireThat(m.workId === trust.workId && m.owner === owner && m.agent === agent,
    'mandate scope or anchor mismatch');
  authenticate(trust.owner, 'mandate', mandateFields(m), m.signature);
  record(f, ['workId', 'mandateDigest', 'commitment', 'signature']);
  workId(f.workId); hex(f.mandateDigest, 32); hex(f.commitment, 32);
  requireThat(f.workId === m.workId && f.mandateDigest === mandateDigest(m),
    'manifest binding mismatch');
  authenticate(trust.agent, 'manifest', manifestFields(f), f.signature);
  const digest = manifestDigest(f);
  let previous = ZERO;
  let suite;
  for (let i = 0; i < headers.length; i++) {
    const h = headers[i];
    record(h, ['workId', 'manifestDigest', 'sequence', 'previous', 'suite',
      'payloadDigest', 'signature']);
    workId(h.workId); hex(h.manifestDigest, 32); hex(h.previous, 32); hex(h.payloadDigest, 32);
    requireThat(h.workId === m.workId && h.manifestDigest === digest &&
      Number.isSafeInteger(h.sequence) && Object.is(h.sequence, i) &&
      h.previous === previous, 'broken header chain');
    transition(suite, h.suite);
    authenticate(trust.owner, 'epoch', signingFields(h), h.signature);
    previous = headDigest(h);
    suite = h.suite;
  }
  record(p, ['nonce', 'ciphertext', 'tag']);
  hex(p.nonce, 12); hex(p.tag, 16);
  requireThat(typeof p.ciphertext === 'string' && p.ciphertext.length >= 64 &&
    p.ciphertext.length <= 2 * (32 + MAX_CONTENT) && p.ciphertext.length % 2 === 0,
    'invalid ciphertext length');
  hex(p.ciphertext, p.ciphertext.length / 2);
  requireThat(payloadDigest(p) === headers.at(-1).payloadDigest, 'payload digest mismatch');
  if (expectedHead !== undefined) requireThat(previous === expectedHead, 'stale head');
  return previous;
}

function encrypt(mandate, manifest, headers, plaintext, suite, ownerPrivate) {
  requireThat(headers.length < MAX_EPOCHS, 'epoch limit');
  transition(headers.at(-1)?.suite, suite);
  const encryptionKey = randomBytes(32);
  const nonce = randomBytes(12);
  const h = { workId: mandate.workId, manifestDigest: manifestDigest(manifest),
    sequence: headers.length, previous: headers.length ? headDigest(headers.at(-1)) : ZERO, suite };
  const cipher = createCipheriv(algorithms.get(suite), encryptionKey, nonce, { authTagLength: 16 });
  cipher.setAAD(bytes('aad', ...headerFields(h)));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const payload = { nonce: nonce.toString('hex'), ciphertext: ciphertext.toString('hex'),
    tag: cipher.getAuthTag().toString('hex') };
  h.payloadDigest = payloadDigest(payload);
  h.signature = signed(ownerPrivate, 'epoch', signingFields(h));
  const bundle = { mandate, manifest, headers: [...headers, h], payload };
  return { bundle, encryptionKey, head: headDigest(h) };
}

export function issueMandate(trust, ownerPrivate) {
  const [owner, agent] = anchors(trust);
  matches(ownerPrivate, trust.owner);
  const m = { workId: trust.workId, owner, agent };
  m.signature = signed(ownerPrivate, 'mandate', mandateFields(m));
  return m;
}

function checkedMandate(mandate, trust) {
  const [owner, agent] = anchors(trust);
  record(mandate, ['workId', 'owner', 'agent', 'signature']);
  const m = { workId: mandate.workId, owner: mandate.owner,
    agent: mandate.agent, signature: mandate.signature };
  workId(m.workId);
  hex(m.owner, 32); hex(m.agent, 32);
  requireThat(m.workId === trust.workId && m.owner === owner && m.agent === agent,
    'mandate scope or anchor mismatch');
  authenticate(trust.owner, 'mandate', mandateFields(m), m.signature);
  return m;
}

// Agent side. The returned handoff is private and contains plaintext.
export function signWork(content, mandate, trust, agentPrivate) {
  requireThat(Buffer.isBuffer(content) && content.length <= MAX_CONTENT, 'invalid content');
  const m = checkedMandate(mandate, trust);
  matches(agentPrivate, trust.agent);
  const copy = Buffer.from(content);
  const salt = randomBytes(32);
  const manifest = { workId: m.workId, mandateDigest: mandateDigest(m),
    commitment: commitment(salt, copy) };
  manifest.signature = signed(agentPrivate, 'manifest', manifestFields(manifest));
  return { mandate: m, manifest, salt: Buffer.from(salt), content: copy };
}

// Owner side. Authenticate the complete handoff before encrypting it.
export function sealSignedWork(handoff, trust, ownerPrivate) {
  record(handoff, ['mandate', 'manifest', 'salt', 'content']);
  const { mandate, manifest, salt, content } = handoff;
  const m = checkedMandate(mandate, trust);
  matches(ownerPrivate, trust.owner);
  record(manifest, ['workId', 'mandateDigest', 'commitment', 'signature']);
  const f = { workId: manifest.workId, mandateDigest: manifest.mandateDigest,
    commitment: manifest.commitment, signature: manifest.signature };
  workId(f.workId); hex(f.mandateDigest, 32);
  const expected = hex(f.commitment, 32);
  requireThat(f.workId === m.workId && f.mandateDigest === mandateDigest(m),
    'manifest binding mismatch');
  authenticate(trust.agent, 'manifest', manifestFields(f), f.signature);
  requireThat(Buffer.isBuffer(salt) && salt.length === 32, 'invalid salt');
  requireThat(Buffer.isBuffer(content) && content.length <= MAX_CONTENT, 'invalid content');
  const saltCopy = Buffer.from(salt);
  const contentCopy = Buffer.from(content);
  const actual = hex(commitment(saltCopy, contentCopy), 32);
  requireThat(timingSafeEqual(actual, expected), 'commitment mismatch');
  return encrypt(m, f, [], Buffer.concat([saltCopy, contentCopy]), AES, ownerPrivate);
}

// Test convenience only. Production roles should use separate signing calls.
export function create(content, trust, ownerPrivate, agentPrivate) {
  requireThat(Buffer.isBuffer(content) && content.length <= MAX_CONTENT, 'invalid content');
  const mandate = issueMandate(trust, ownerPrivate);
  const handoff = signWork(content, mandate, trust, agentPrivate);
  return sealSignedWork(handoff, trust, ownerPrivate);
}

function decrypt(bundle, trust, expectedHead, encryptionKey) {
  hex(expectedHead, 32);
  verify(bundle, trust, expectedHead);
  const h = bundle.headers.at(-1);
  const p = bundle.payload;
  const decipher = createDecipheriv(algorithms.get(h.suite), secret(encryptionKey),
    hex(p.nonce, 12), { authTagLength: 16 });
  decipher.setAAD(bytes('aad', ...headerFields(h)));
  decipher.setAuthTag(hex(p.tag, 16));
  const plaintext = Buffer.concat([decipher.update(Buffer.from(p.ciphertext, 'hex')), decipher.final()]);
  const actual = commitment(plaintext.subarray(0, 32), plaintext.subarray(32));
  requireThat(timingSafeEqual(hex(actual, 32), hex(bundle.manifest.commitment, 32)),
    'commitment mismatch');
  return plaintext;
}

export function open(bundle, trust, expectedHead, encryptionKey) {
  return Buffer.from(decrypt(bundle, trust, expectedHead, encryptionKey).subarray(32));
}

export function migrate(bundle, trust, expectedHead, encryptionKey, ownerPrivate, suite) {
  anchors(trust);
  matches(ownerPrivate, trust.owner);
  const plaintext = decrypt(bundle, trust, expectedHead, encryptionKey);
  const { mandate, manifest, headers } = structuredClone(bundle);
  return encrypt(mandate, manifest, headers, plaintext, suite, ownerPrivate);
}

// One synchronous, in-memory register for one externally pinned work.
export class HeadStore {
  #trust;
  #head;
  #length;
  constructor(bundle, trust, expectedHead) {
    hex(expectedHead, 32);
    this.#head = verify(bundle, trust, expectedHead);
    this.#trust = Object.freeze({ ...trust });
    this.#length = bundle.headers.length;
  }
  get head() { return this.#head; }
  advance(expectedHead, candidate) {
    hex(expectedHead, 32);
    requireThat(expectedHead === this.#head, 'stale CAS');
    const next = verify(candidate, this.#trust);
    requireThat(candidate.headers.length === this.#length + 1 &&
      candidate.headers.at(-1).previous === this.#head, 'not exact successor');
    this.#head = next;
    this.#length++;
    return next;
  }
}
