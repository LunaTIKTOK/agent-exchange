// SPDX-License-Identifier: MIT
import * as pep from '@nolai/libpep-wasm';
import {
  randomBytes, createHash, generateKeyPairSync, sign, verify, createPublicKey
} from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { once } from 'node:events';
import assert from 'node:assert/strict';

const filename = fileURLToPath(import.meta.url);
const LIMIT = 1024 * 1024;
const N = 2;
export const SOURCE = 'synthetic/work/source/v1';
export const TARGET = 'synthetic/work/recipient/v1';
const secret = () => randomBytes(32).toString('hex');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = s => Buffer.from(s, 'utf8');
const contexts = () => [new pep.EncryptionContext(SOURCE), new pep.EncryptionContext(TARGET)];

function check(condition) {
  if (!condition) throw new Error('Pilot validation failed');
}
function string(s) {
  check(typeof s === 'string' && s.length > 0 && Buffer.byteLength(s) <= LIMIT);
  return s;
}
function shape(x, keys) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x));
  const actual = Object.keys(x);
  check(actual.length === keys.length && keys.every(k => Object.hasOwn(x, k)));
}
function encode(x) {
  const line = JSON.stringify(x) + '\n';
  check(Buffer.byteLength(line) <= LIMIT);
  return line;
}
async function* messages(stream) {
  let pending = Buffer.alloc(0);
  for await (const chunk of stream) {
    let start = 0;
    for (;;) {
      const end = chunk.indexOf(10, start);
      const part = chunk.subarray(start, end < 0 ? chunk.length : end);
      check(pending.length + part.length < LIMIT);
      pending = Buffer.concat([pending, part]);
      if (end < 0) break;
      check(pending.length > 0);
      yield JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(pending));
      pending = Buffer.alloc(0);
      start = end + 1;
      if (start === chunk.length) break;
    }
  }
  check(pending.length === 0);
}
function readProof(s) {
  return pep.LongAttributeRekeyProof.fromJSON(string(s));
}
function readCipher(s) {
  return pep.LongEncryptedAttribute.deserialize(string(s));
}
function step(cipher, proof, pin) {
  const commitment = pep.VerifiableRekeyCommitment.fromJSON(string(pin));
  const result = new pep.Verifier().verifyLongAttributeRekey(
    readCipher(cipher), readProof(proof), commitment
  );
  check(result != null);
  return string(result.serialize());
}

// A child serves exactly one setup request followed by one update request.
async function worker() {
  const input = messages(process.stdin);
  const first = await input.next();
  check(!first.done);
  const init = first.value;
  shape(init, ['pseudo', 'rekey', 'factor']);
  check(/^[0-9a-f]{64}$/.test(string(init.pseudo)));
  check(/^[0-9a-f]{64}$/.test(string(init.rekey)));
  const distributed = new pep.DistributedTranscryptor(
    init.pseudo, init.rekey, pep.BlindingFactor.fromHex(string(init.factor))
  );
  const transcryptor = new pep.Transcryptor(init.pseudo, init.rekey);
  const pin = string(distributed.attributeRekeyCommitment(...contexts()).toJSON());
  check(pin === transcryptor.attributeRekeyCommitment(...contexts()).toJSON());
  const info = transcryptor.attributeRekeyInfo(...contexts());
  const setup = {
    sourceShare: distributed.attributeSessionKeyShare(new pep.EncryptionContext(SOURCE)).toHex(),
    targetShare: distributed.attributeSessionKeyShare(new pep.EncryptionContext(TARGET)).toHex(),
    pin
  };
  process.stdout.write(encode(setup));
  const second = await input.next();
  check(!second.done);
  shape(second.value, ['cipher']);
  const proof = transcryptor.verifiableLongAttributeRekey(
    readCipher(second.value.cipher), info
  );
  process.stdout.write(encode({ proof: string(proof.toJSON()) }));
  check((await input.next()).done);
}

async function verifierWorker() {
  const input = messages(process.stdin);
  const first = await input.next();
  check(!first.done);
  check((await input.next()).done);
  const request = first.value;
  shape(request, ['bundle', 'trust', 'agentPublic']);
  const der = Buffer.from(string(request.agentPublic), 'base64');
  check(der.length === 44 && der.toString('base64') === request.agentPublic);
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  check(key.asymmetricKeyType === 'ed25519');
  check(key.export({ format: 'der', type: 'spki' }).equals(der));
  const cipher = verifyPublic(request.bundle, request.trust, key);
  process.stdout.write(encode({ cipher }));
}

function proxy(mode = '--proxy') {
  check(mode === '--proxy' || mode === '--verify');
  const child = spawn(process.execPath, [filename, mode], {
    shell: false, windowsHide: true, env: {},
    stdio: ['pipe', 'pipe', 'ignore']
  });
  const output = messages(child.stdout);
  const closed = once(child, 'close').then(([code]) => code, () => -1);
  child.stdin.on('error', () => {});
  const timer = setTimeout(() => child.kill(), 30000);
  timer.unref();
  return {
    async request(value, last = false) {
      const line = encode(value);
      if (last) child.stdin.end(line);
      else child.stdin.write(line);
      const reply = await output.next();
      check(!reply.done);
      if (last) {
        check((await output.next()).done);
        check(await closed === 0);
        clearTimeout(timer);
      }
      return reply.value;
    },
    async close() {
      clearTimeout(timer);
      if (child.exitCode === null) child.kill();
      await closed;
    }
  };
}

function signedArtifact(original, signature) {
  return bytes(JSON.stringify([
    'npep-pilot/signed-artifact/v2', original.toString('base64'), signature
  ]));
}
function commitment(salt, original, signature) {
  check(/^[0-9a-f]{64}$/.test(string(salt)));
  return digest(Buffer.concat([
    bytes('npep-pilot/work/v2\0'), Buffer.from(salt, 'hex'),
    signedArtifact(original, signature)
  ]));
}
function signatureBytes(value) {
  const raw = Buffer.from(string(value), 'base64');
  check(raw.length === 64 && raw.toString('base64') === value);
  return raw;
}
function binding(record) {
  return bytes(JSON.stringify([
    'npep-pilot/binding/v2', record.source, record.target,
    record.workId, record.workDigest, record.cipherDigest, record.pins
  ]));
}
function validateTrust(trust, agentPublic) {
  shape(trust, ['source', 'target', 'workId', 'workDigest', 'cipherDigest', 'pins', 'bindingSignature']);
  check(agentPublic?.type === 'public' && agentPublic.asymmetricKeyType === 'ed25519');
  check(trust.source === SOURCE && trust.target === TARGET);
  check(Array.isArray(trust.pins) && trust.pins.length === N);
  trust.pins.forEach(string);
  check(trust.pins[0] !== trust.pins[1]);
  for (const k of ['workDigest', 'cipherDigest', 'workId']) {
    check(/^[0-9a-f]{64}$/.test(string(trust[k])));
  }
  check(verify(null, binding(trust), agentPublic,
    signatureBytes(trust.bindingSignature)));
}

// agentPublic and trust are external authenticated inputs. No private keys here.
export function verifyPublic(bundle, trust, agentPublic) {
  validateTrust(trust, agentPublic);
  shape(bundle, ['source', 'target', 'workId', 'original', 'proofs']);
  check(bundle.source === trust.source && bundle.target === trust.target);
  check(bundle.workId === trust.workId);
  check(Array.isArray(bundle.proofs) && bundle.proofs.length === N);
  let current = string(bundle.original);
  check(digest(bytes(current)) === trust.cipherDigest);
  for (let i = 0; i < N; i++) {
    current = step(current, bundle.proofs[i], trust.pins[i]);
  }
  return current;
}

export async function verifyPublicProcess(bundle, trust, agentPublic) {
  validateTrust(trust, agentPublic);
  shape(bundle, ['source', 'target', 'workId', 'original', 'proofs']);
  check(Array.isArray(bundle.proofs) && bundle.proofs.length === N);
  const request = {
    bundle: {
      source: string(bundle.source), target: string(bundle.target),
      workId: string(bundle.workId), original: string(bundle.original),
      proofs: Array.from(bundle.proofs, string)
    },
    trust: {
      source: trust.source, target: trust.target, workId: trust.workId,
      workDigest: trust.workDigest, cipherDigest: trust.cipherDigest,
      pins: Array.from(trust.pins, string), bindingSignature: trust.bindingSignature
    },
    agentPublic: agentPublic.export({ format: 'der', type: 'spki' }).toString('base64')
  };
  const child = proxy('--verify');
  try {
    const reply = await child.request(request, true);
    shape(reply, ['cipher']);
    return string(reply.cipher);
  } finally {
    await child.close();
  }
}

// Recipient-only opening. Never include it in the public manifest or verifier IPC.
export function verifyArtifact(original, trust, agentPublic, opening) {
  validateTrust(trust, agentPublic);
  shape(opening, ['salt', 'signature']);
  check(Buffer.isBuffer(original) && original.length > 0 && original.length <= 256);
  const signature = signatureBytes(opening.signature);
  check(commitment(opening.salt, original, opening.signature) === trust.workDigest);
  check(verify(null, original, agentPublic, signature));
  return true;
}

export async function pilot(text = 'Synthetic agent work: sum(17,25)=42; run=001', recipientCheck) {
  check(recipientCheck === undefined || typeof recipientCheck === 'function');
  check(typeof text === 'string' && /^[\x20-\x7e]+$/.test(text));
  const original = bytes(text);
  check(original.length <= 256);
  const agent = generateKeyPairSync('ed25519');
  const signature = sign(null, original, agent.privateKey).toString('base64');
  const [globalPublic, blinded, factors] = pep.makeDistributedAttributeGlobalKeys(N);
  check(Array.isArray(factors) && factors.length === N);
  const publicId = string(globalPublic.toHex());
  // Serialize before any potentially consuming wasm-bindgen call.
  const blindedHex = string(blinded.toHex());
  const children = [];
  try {
    const setup = [];
    for (let i = 0; i < N; i++) {
      const child = proxy();
      children.push(child);
      const init = { pseudo: secret(), rekey: secret(), factor: factors[i].toHex() };
      const [from, to] = contexts();
      // Independently derive the expected commitment in the trusted harness.
      const expected = new pep.Transcryptor(init.pseudo, init.rekey)
        .attributeRekeyCommitment(from, to).toJSON();
      const reply = await child.request(init);
      shape(reply, ['sourceShare', 'targetShare', 'pin']);
      check(reply.pin === string(expected));
      setup.push({ sourceShare: string(reply.sourceShare),
        targetShare: string(reply.targetShare), pin: expected });
    }
    const session = field => pep.makeAttributeSessionKey(
      pep.BlindedAttributeGlobalSecretKey.fromHex(blindedHex),
      setup.map(x => pep.AttributeSessionKeyShare.fromHex(x[field]))
    );
    const sourceKeys = session('sourceShare');
    const targetKeys = session('targetShare');
    const salt = secret();
    const envelope = JSON.stringify({ version: 2, text, salt, signature });
    const attribute = pep.LongAttribute.fromStringPadded(envelope);
    const cipher = string(pep.encryptLongAttribute(attribute, sourceKeys.public).serialize());
    const trust = {
      source: SOURCE, target: TARGET, workId: secret(),
      workDigest: commitment(salt, original, signature), cipherDigest: digest(bytes(cipher)),
      pins: setup.map(x => x.pin)
    };
    trust.bindingSignature = sign(null, binding(trust), agent.privateKey).toString('base64');
    Object.freeze(trust.pins);
    Object.freeze(trust);
    validateTrust(trust, agent.publicKey);
    const bundle = { source: SOURCE, target: TARGET, workId: trust.workId,
      original: cipher, proofs: [] };
    let current = cipher;
    for (let i = 0; i < N; i++) {
      const reply = await children[i].request({ cipher: current }, true);
      shape(reply, ['proof']);
      current = step(current, reply.proof, trust.pins[i]);
      bundle.proofs.push(reply.proof);
    }
    const reconstructed = await verifyPublicProcess(bundle, trust, agent.publicKey);
    assert.equal(reconstructed, current);
    const decoded = JSON.parse(string(pep.decryptLongAttribute(
      readCipher(reconstructed), targetKeys.secret
    ).toStringPadded()));
    shape(decoded, ['version', 'text', 'salt', 'signature']);
    check(decoded.version === 2);
    check(/^[\x20-\x7e]+$/.test(string(decoded.text)));
    const recovered = bytes(decoded.text);
    const opening = Object.freeze({ salt: decoded.salt, signature: decoded.signature });
    verifyArtifact(recovered, trust, agent.publicKey, opening);
    check(recovered.equals(original));
    check(decoded.signature === signature && decoded.salt === salt);
    // Optional trusted recipient-side test hook. The returned record stays public.
    if (recipientCheck) await recipientCheck(Buffer.from(recovered), opening);
    return { bundle, trust, agentPublic: agent.publicKey, publicId };
  } finally {
    await Promise.all(children.map(c => c.close()));
  }
}

if (process.argv[1] && resolve(process.argv[1]) === filename) {
  try {
    if (process.argv[2] === '--proxy') await worker();
    else if (process.argv[2] === '--verify') await verifierWorker();
    else {
      await pilot();
      console.log('PASS: two verified rekeys and recipient signature validation');
    }
  } catch {
    process.stderr.write('Pilot failed; sensitive diagnostics suppressed.\n');
    process.exitCode = 1;
    if (['--proxy', '--verify'].includes(process.argv[2])) process.exit(1);
  }
}
