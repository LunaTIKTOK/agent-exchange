// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, createHash, createCipheriv, sign } from 'node:crypto';
import { AES, CHACHA, MAX_CONTENT, MAX_EPOCHS, create, verify, open, migrate,
  HeadStore, fingerprint } from './envelope.mjs';

const pair = () => generateKeyPairSync('ed25519');
const owner = pair(), agent = pair(), stranger = pair();
const trust = { workId: 'synthetic-001', owner: owner.publicKey, agent: agent.publicKey };
const content = Buffer.from('Synthetic agent research notes');
const fresh = () => create(content, trust, owner.privateKey, agent.privateKey);
const copy = x => JSON.parse(JSON.stringify(x));
const rotate = (x, suite = CHACHA) => migrate(x.bundle, trust, x.head,
  x.encryptionKey, owner.privateKey, suite);
const read = x => open(x.bundle, trust, x.head, x.encryptionKey);
const flip = s => (s[0] === '0' ? '1' : '0') + s.slice(1);

// Independent protocol encoding for deliberately inconsistent signed fixtures.
const encode = (domain, ...args) => Buffer.from(JSON.stringify(['SWE/1/' + domain, ...args]));
const digest = (domain, ...args) => createHash('sha256').update(encode(domain, ...args)).digest('hex');
function resign(h) {
  const fields = [h.workId, h.manifestDigest, h.sequence, h.previous, h.suite, h.payloadDigest];
  h.signature = sign(null, encode('epoch', ...fields), owner.privateKey).toString('hex');
  return digest('signed-head', ...fields, h.signature);
}

test('portable AES genesis to ChaCha with immutable signed records', () => {
  const a = fresh();
  const before = JSON.stringify(a.bundle);
  const b = rotate({ ...a, bundle: copy(a.bundle) });
  b.bundle = copy(b.bundle);
  assert.deepEqual(read(b), content);
  assert.equal(JSON.stringify(a.bundle), before);
  for (const field of ['mandate', 'manifest']) {
    assert.equal(JSON.stringify(b.bundle[field]), JSON.stringify(a.bundle[field]));
  }
  assert.deepEqual(b.bundle.headers.map(h => h.suite), [AES, CHACHA]);
  assert.deepEqual(b.bundle.headers[0], a.bundle.headers[0]);
  assert.equal(b.bundle.headers[1].previous, a.head);
  assert.notDeepEqual(a.encryptionKey, b.encryptionKey);
  assert.notEqual(a.bundle.payload.nonce, b.bundle.payload.nonce);
  assert.notEqual(a.bundle.payload.ciphertext, b.bundle.payload.ciphertext);
  assert.ok(!JSON.stringify(b.bundle).includes(a.bundle.payload.ciphertext));
  assert.ok(!JSON.stringify(b.bundle).includes(b.encryptionKey.toString('hex')));
});

test('SPKI fingerprint and randomized commitments', () => {
  const der = agent.publicKey.export({ format: 'der', type: 'spki' });
  assert.equal(fingerprint(agent.publicKey), createHash('sha256').update(der).digest('hex'));
  assert.notEqual(fresh().bundle.manifest.commitment, fresh().bundle.manifest.commitment);
});

test('wrong decryption key and old key fail', () => {
  const a = fresh(), b = rotate(a);
  assert.throws(() => read({ ...b, encryptionKey: a.encryptionKey }));
  assert.throws(() => rotate({ ...a, encryptionKey: randomBytes(32) }));
  assert.throws(() => read({ ...a, encryptionKey: randomBytes(31) }));
});

for (const field of ['mandate', 'manifest', 'header']) {
  test('reject forged ' + field + ' signature', () => {
    const x = fresh();
    const record = field === 'header' ? x.bundle.headers[0] : x.bundle[field];
    record.signature = flip(record.signature);
    assert.throws(() => verify(x.bundle, trust), /signature/);
  });
}

test('wrong issuer anchor', () => {
  assert.throws(() => verify(fresh().bundle, { ...trust, owner: stranger.publicKey }), /anchor/);
});

test('wrong agent anchor and signing key', () => {
  assert.throws(() => verify(fresh().bundle, { ...trust, agent: stranger.publicKey }), /anchor/);
  assert.throws(() => create(content, trust, owner.privateKey, stranger.privateKey), /mismatch/);
});

test('mandate cannot authorize another work', () => {
  const x = fresh();
  assert.throws(() => verify(x.bundle, { ...trust, workId: 'other' }), /scope/);
  x.bundle.manifest.workId = 'other';
  assert.throws(() => verify(x.bundle, trust), /binding/);
});

test('migration requires owner signing key', () => {
  const x = fresh();
  assert.throws(() => migrate(x.bundle, trust, x.head, x.encryptionKey,
    stranger.privateKey, CHACHA), /mismatch/);
});

test('nonce, ciphertext and tag tampering rejected before decryption', () => {
  for (const field of ['nonce', 'ciphertext', 'tag']) {
    const x = fresh();
    x.bundle.payload[field] = flip(x.bundle.payload[field]);
    assert.throws(() => read(x), /payload digest/);
  }
});

test('current head required for open and migration', () => {
  const a = fresh(), b = rotate(a);
  for (const head of [undefined, null, a.head, '00'.repeat(32)]) {
    assert.throws(() => read({ ...b, head }));
    assert.throws(() => rotate({ ...b, head }));
  }
});

test('reordered and truncated chains fail', () => {
  const x = rotate(rotate(fresh()));
  const b = copy(x.bundle);
  b.headers.reverse();
  assert.throws(() => verify(b, trust), /chain/);
  x.bundle.headers.shift();
  assert.throws(() => verify(x.bundle, trust), /chain/);
});

test('valid historical bundle rejected against newer pin', () => {
  const a = fresh(), b = rotate(a);
  assert.equal(verify(a.bundle, trust), a.head);
  assert.throws(() => verify(a.bundle, trust, b.head), /stale/);
});

test('downgrade rejected even with owner signature', () => {
  const a = rotate(fresh());
  assert.throws(() => rotate(a, AES), /forbidden/);
  const b = rotate(a);
  const h = b.bundle.headers.at(-1);
  h.suite = AES;
  resign(h);
  assert.throws(() => verify(b.bundle, trust), /forbidden/);
});

test('genesis policy and suite allowlist', () => {
  const a = fresh();
  assert.throws(() => rotate(a, 'AES-128-GCM'), /unsupported/);
  a.bundle.headers[0].suite = CHACHA;
  resign(a.bundle.headers[0]);
  assert.throws(() => verify(a.bundle, trust), /forbidden/);
});

test('same-suite rotations refresh keys', () => {
  for (const a of [fresh(), rotate(fresh())]) {
    const b = rotate(a, a.bundle.headers.at(-1).suite);
    assert.notDeepEqual(a.encryptionKey, b.encryptionKey);
    assert.deepEqual(read(b), content);
  }
});

test('strict parsed records and encodings', () => {
  const a = fresh();
  for (const edit of [
    b => { b.key = 'embedded'; }, b => { b.mandate.publicKey = 'fake'; },
    b => { delete b.manifest.signature; }, b => { b.headers = null; },
    b => { b.headers = []; }, b => { b.headers[0].sequence = '0'; },
    b => { b.headers[0].sequence = -0; }, b => { b.headers[0].suite = []; },
    b => { b.payload.nonce = 'AB'.repeat(12); }, b => { b.payload.tag = '00'; },
    b => { b.payload.ciphertext = '0'.repeat(65); }, b => { b.payload = []; },
    b => { b.payload.ciphertext = '00'.repeat(MAX_CONTENT + 33); },
    b => { b.manifest.commitment = null; }, b => { b.mandate.workId = 'bad\n'; }
  ]) {
    const b = copy(a.bundle); edit(b);
    assert.throws(() => verify(b, trust));
  }
});

test('content boundaries include empty and 64 KiB', () => {
  for (const n of [0, MAX_CONTENT]) {
    const input = randomBytes(n);
    assert.deepEqual(read(create(input, trust, owner.privateKey, agent.privateKey)), input);
  }
  assert.throws(() => create(Buffer.alloc(MAX_CONTENT + 1), trust, owner.privateKey, agent.privateKey));
  assert.throws(() => create('text', trust, owner.privateKey, agent.privateKey));
});

test('epoch limit enforced in migration and verification', () => {
  let x = fresh();
  while (x.bundle.headers.length < MAX_EPOCHS) x = rotate(x);
  assert.deepEqual(read(x), content);
  assert.throws(() => rotate(x), /limit/);
  x.bundle.headers.push(x.bundle.headers.at(-1));
  assert.throws(() => verify(x.bundle, trust), /count/);
});

test('CAS accepts only one competing successor', () => {
  const a = fresh(), b = rotate(a), c = rotate(a);
  const store = new HeadStore(a.bundle, trust, a.head);
  assert.equal(store.advance(a.head, b.bundle), b.head);
  assert.throws(() => store.advance(a.head, c.bundle), /stale/);
  assert.throws(() => store.advance(b.head, c.bundle), /successor/);
  assert.equal(store.head, b.head);
});

test('CAS rejects skipped, unrelated and corrupted successors', () => {
  const a = fresh(), b = rotate(a), store = new HeadStore(a.bundle, trust, a.head);
  assert.throws(() => store.advance(a.head, rotate(b).bundle), /successor/);
  assert.throws(() => store.advance(a.head, rotate(fresh()).bundle), /successor/);
  b.bundle.payload.tag = flip(b.bundle.payload.tag);
  assert.throws(() => store.advance(a.head, b.bundle), /payload/);
  assert.equal(store.head, a.head);
});

test('valid owner-signed AEAD cannot substitute different committed content', () => {
  const x = fresh();
  const h = x.bundle.headers[0], p = x.bundle.payload;
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', x.encryptionKey, nonce, { authTagLength: 16 });
  cipher.setAAD(encode('aad', h.workId, h.manifestDigest, h.sequence, h.previous, h.suite));
  p.nonce = nonce.toString('hex');
  p.ciphertext = Buffer.concat([cipher.update(Buffer.concat([randomBytes(32),
    Buffer.from('substitution')])), cipher.final()]).toString('hex');
  p.tag = cipher.getAuthTag().toString('hex');
  h.payloadDigest = digest('payload', p.nonce, p.ciphertext, p.tag);
  x.head = resign(h);
  assert.equal(verify(x.bundle, trust), x.head);
  assert.throws(() => read(x), /commitment mismatch/);
  assert.throws(() => rotate(x), /commitment mismatch/);
});


import { signWork, sealSignedWork, issueMandate as splitIssueMandate,
  verify as splitVerify, open as splitOpen, MAX_CONTENT as splitMaxContent } from './envelope.mjs';

function splitFixture() {
  const owner = generateKeyPairSync('ed25519');
  const agent = generateKeyPairSync('ed25519');
  const other = generateKeyPairSync('ed25519');
  const trust = { workId: 'split-work', owner: owner.publicKey, agent: agent.publicKey };
  const content = Buffer.from('independent signing roles');
  const mandate = splitIssueMandate(trust, owner.privateKey);
  const handoff = signWork(content, mandate, trust, agent.privateKey);
  return { owner, agent, other, trust, content, mandate, handoff };
}

function splitFlipHex(value) {
  return (value[0] === '0' ? '1' : '0') + value.slice(1);
}

test('split signing uses only the private key of each role', () => {
  const owner = generateKeyPairSync('ed25519');
  const agent = generateKeyPairSync('ed25519');
  const trust = { workId: 'role-boundary', owner: owner.publicKey, agent: agent.publicKey };
  const content = Buffer.from('private work');
  function ownerIssue(pins, ownerKey) {
    return splitIssueMandate(pins, ownerKey);
  }
  function agentSign(data, mandate, pins, agentKey) {
    return signWork(data, mandate, pins, agentKey);
  }
  function ownerSeal(handoff, pins, ownerKey) {
    return sealSignedWork(handoff, pins, ownerKey);
  }
  const mandate = ownerIssue(trust, owner.privateKey);
  const handoff = agentSign(content, mandate, trust, agent.privateKey);
  assert.deepEqual(Object.keys(handoff).sort(), ['content', 'mandate', 'manifest', 'salt']);
  assert.ok(Buffer.isBuffer(handoff.content));
  assert.ok(Buffer.isBuffer(handoff.salt));
  assert.equal(handoff.salt.length, 32);
  assert.notStrictEqual(handoff.content, content);
  assert.notStrictEqual(handoff.mandate, mandate);
  const expected = Buffer.from(content);
  content.fill(0);
  mandate.signature = splitFlipHex(mandate.signature);
  assert.deepEqual(handoff.content, expected);
  const { bundle, encryptionKey, head } = ownerSeal(handoff, trust, owner.privateKey);
  assert.equal(splitVerify(bundle, trust, head), head);
  assert.deepEqual(splitOpen(bundle, trust, head, encryptionKey), expected);
  handoff.content.fill(0);
  handoff.salt.fill(0);
  handoff.manifest.signature = splitFlipHex(handoff.manifest.signature);
  handoff.mandate.signature = splitFlipHex(handoff.mandate.signature);
  assert.deepEqual(splitOpen(bundle, trust, head, encryptionKey), expected);
});

test('split signing rejects wrong role keys and untrusted mandates', () => {
  const { owner, agent, other, trust, content, mandate, handoff } = splitFixture();
  assert.throws(() => splitIssueMandate(trust, other.privateKey));
  assert.throws(() => signWork(content, mandate, trust, other.privateKey));
  assert.throws(() => signWork(content, mandate, trust, owner.privateKey));
  assert.throws(() => sealSignedWork(handoff, trust, other.privateKey));
  assert.throws(() => sealSignedWork(handoff, trust, agent.privateKey));
  const badSignature = { ...mandate, signature: splitFlipHex(mandate.signature) };
  assert.throws(() => signWork(content, badSignature, trust, agent.privateKey));
  assert.throws(() => signWork(content, { ...mandate, extra: true }, trust, agent.privateKey));
  for (const pins of [{ ...trust, workId: 'different-work' },
    { ...trust, owner: other.publicKey }, { ...trust, agent: other.publicKey }]) {
    assert.throws(() => signWork(content, mandate, pins, agent.privateKey));
    assert.throws(() => sealSignedWork(handoff, pins, owner.privateKey));
  }
  const foreign = splitIssueMandate({ ...trust, owner: other.publicKey }, other.privateKey);
  assert.throws(() => signWork(content, foreign, trust, agent.privateKey));
  const foreignAgent = splitIssueMandate({ ...trust, agent: other.publicKey }, owner.privateKey);
  assert.throws(() => signWork(content, foreignAgent, trust, agent.privateKey));
});

test('sealing rejects altered content, salt, mandate and manifest', () => {
  const { owner, trust, handoff } = splitFixture();
  const reject = candidate => assert.throws(() => sealSignedWork(candidate, trust, owner.privateKey));
  const content = Buffer.from(handoff.content);
  content[0] ^= 1;
  const salt = Buffer.from(handoff.salt);
  salt[0] ^= 1;
  assert.throws(() => sealSignedWork({ ...handoff, content }, trust, owner.privateKey),
    /commitment mismatch/);
  assert.throws(() => sealSignedWork({ ...handoff, salt }, trust, owner.privateKey),
    /commitment mismatch/);
  for (const field of ['owner', 'agent', 'signature']) {
    reject({ ...handoff, mandate: { ...handoff.mandate,
      [field]: splitFlipHex(handoff.mandate[field]) } });
  }
  for (const field of ['mandateDigest', 'commitment', 'signature']) {
    reject({ ...handoff, manifest: { ...handoff.manifest,
      [field]: splitFlipHex(handoff.manifest[field]) } });
  }
  reject({ ...handoff, mandate: { ...handoff.mandate, workId: 'other' } });
  reject({ ...handoff, manifest: { ...handoff.manifest, workId: 'other' } });
  reject({ ...handoff, mandate: { ...handoff.mandate, extra: true } });
  reject({ ...handoff, manifest: { ...handoff.manifest, extra: true } });
  reject({ ...handoff, extra: true });
  const otherTrust = { ...trust, workId: 'other' };
  const otherMandate = splitIssueMandate(otherTrust, owner.privateKey);
  reject({ ...handoff, mandate: otherMandate });
  assert.throws(() => sealSignedWork({ ...handoff, mandate: otherMandate },
    otherTrust, owner.privateKey), /manifest binding mismatch/);
});

test('split signing enforces buffer types and size boundaries', () => {
  const { owner, agent, trust, mandate, handoff } = splitFixture();
  for (const content of ['', new Uint8Array(1), Buffer.alloc(splitMaxContent + 1)]) {
    assert.throws(() => signWork(content, mandate, trust, agent.privateKey), /invalid content/);
    assert.throws(() => sealSignedWork({ ...handoff, content }, trust, owner.privateKey),
      /invalid content/);
  }
  for (const salt of [Buffer.alloc(31), Buffer.alloc(33), new Uint8Array(32), null]) {
    assert.throws(() => sealSignedWork({ ...handoff, salt }, trust, owner.privateKey),
      /invalid salt/);
  }
  for (const content of [Buffer.alloc(0), Buffer.alloc(splitMaxContent, 7)]) {
    const signed = signWork(content, mandate, trust, agent.privateKey);
    const result = sealSignedWork(signed, trust, owner.privateKey);
    assert.deepEqual(splitOpen(result.bundle, trust, result.head, result.encryptionKey), content);
  }
});

test('sealing uses fresh encryption keys and excludes private material from bundles', () => {
  const { owner, trust, handoff } = splitFixture();
  const first = sealSignedWork(handoff, trust, owner.privateKey);
  const second = sealSignedWork(handoff, trust, owner.privateKey);
  assert.equal(first.encryptionKey.length, 32);
  assert.notDeepEqual(first.encryptionKey, second.encryptionKey);
  assert.notEqual(first.head, second.head);
  for (const { bundle, encryptionKey, head } of [first, second]) {
    assert.deepEqual(Object.keys(bundle).sort(), ['headers', 'mandate', 'manifest', 'payload']);
    assert.deepEqual(Object.keys(bundle.mandate).sort(), ['agent', 'owner', 'signature', 'workId']);
    assert.deepEqual(Object.keys(bundle.manifest).sort(),
      ['commitment', 'mandateDigest', 'signature', 'workId']);
    assert.deepEqual(Object.keys(bundle.payload).sort(), ['ciphertext', 'nonce', 'tag']);
    assert.equal(bundle.headers.length, 1);
    assert.deepEqual(Object.keys(bundle.headers[0]).sort(),
      ['manifestDigest', 'payloadDigest', 'previous', 'sequence', 'signature', 'suite', 'workId']);
    const serialized = JSON.stringify(bundle);
    assert.ok(!serialized.includes(encryptionKey.toString('hex')));
    assert.ok(!serialized.includes(encryptionKey.toString('base64')));
    assert.ok(!serialized.includes(handoff.salt.toString('hex')));
    assert.ok(!serialized.includes(handoff.content.toString('hex')));
    assert.ok(!serialized.includes(handoff.content.toString('utf8')));
    assert.equal(splitVerify(bundle, trust, head), head);
    assert.deepEqual(splitOpen(bundle, trust, head, encryptionKey), handoff.content);
  }
});
