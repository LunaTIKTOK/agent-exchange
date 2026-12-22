// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify, randomBytes } from 'node:crypto';
import * as pep from '@nolai/libpep-wasm';
import { pilot, verifyPublic, verifyPublicProcess, verifyArtifact, SOURCE, TARGET } from './pilot.mjs';

function mutateProof(serialized) {
  const root = JSON.parse(serialized);
  function change(x) {
    if (x === null || typeof x !== 'object') return false;
    for (const k of Object.keys(x)) {
      const v = x[k];
      if (typeof v === 'string' && /^[0-9a-fA-F]{32,}$/.test(v)) {
        x[k] = (v[0] === '0' ? '1' : '0') + v.slice(1);
        return true;
      }
      if (Array.isArray(v) && v.length >= 16 &&
          v.every(n => Number.isInteger(n) && n >= 0 && n <= 255)) {
        v[0] ^= 1;
        return true;
      }
      if (change(v)) return true;
    }
    return false;
  }
  if (change(root)) return JSON.stringify(root);
  return serialized.slice(0, -1);
}

function rawStep(cipher, proof, pin) {
  return new pep.Verifier().verifyLongAttributeRekey(
    pep.LongEncryptedAttribute.deserialize(cipher),
    pep.LongAttributeRekeyProof.fromJSON(proof),
    pep.VerifiableRekeyCommitment.fromJSON(pin)
  ).serialize();
}

test('Node 24 and required runtime exports', () => {
  assert.equal(process.versions.node.split('.')[0], '24');
  for (const name of [
    'makeDistributedAttributeGlobalKeys', 'makeAttributeSessionKey',
    'BlindedAttributeGlobalSecretKey',
    'BlindingFactor', 'DistributedTranscryptor', 'AttributeSessionKeyShare',
    'EncryptionContext', 'Transcryptor', 'LongAttribute',
    'LongEncryptedAttribute', 'encryptLongAttribute', 'decryptLongAttribute',
    'LongAttributeRekeyProof', 'VerifiableRekeyCommitment', 'Verifier'
  ]) assert.equal(typeof pep[name], 'function', name);
  assert.equal(typeof pep.BlindedAttributeGlobalSecretKey.fromHex, 'function');
  assert.equal(typeof pep.BlindedAttributeGlobalSecretKey.prototype.toHex, 'function');
  assert.equal(typeof pep.AttributeSessionKeyShare.fromHex, 'function');
  for (const [type, methods] of [
    ['DistributedTranscryptor', ['attributeSessionKeyShare', 'attributeRekeyInfo', 'attributeRekeyCommitment']],
    ['Transcryptor', ['attributeRekeyInfo', 'attributeRekeyCommitment', 'verifiableLongAttributeRekey']],
    ['Verifier', ['verifyLongAttributeRekey']]
  ]) for (const name of methods) assert.equal(typeof pep[type].prototype[name], 'function', name);
});

test('fresh WASM inputs support repeated independent session derivation', () => {
  const [, blinded, factors] = pep.makeDistributedAttributeGlobalKeys(2);
  const hex = blinded.toHex();
  assert.equal(pep.BlindedAttributeGlobalSecretKey.fromHex(hex).toHex(), hex);
  const proxies = factors.map(factor => new pep.DistributedTranscryptor(
    randomBytes(32).toString('hex'), randomBytes(32).toString('hex'),
    pep.BlindingFactor.fromHex(factor.toHex())
  ));
  const shares = context => proxies.map(p =>
    p.attributeSessionKeyShare(new pep.EncryptionContext(context)).toHex());
  const source = shares(SOURCE);
  const target = shares(TARGET);
  const derive = values => pep.makeAttributeSessionKey(
    pep.BlindedAttributeGlobalSecretKey.fromHex(hex),
    values.map(value => pep.AttributeSessionKeyShare.fromHex(value))
  );
  const first = derive(source);
  const second = derive(target);
  const repeated = derive(source);
  const message = 'Synthetic ownership regression';
  const encrypt = keys => pep.encryptLongAttribute(
    pep.LongAttribute.fromStringPadded(message), keys.public
  ).serialize();
  const decrypt = (cipher, keys) => pep.decryptLongAttribute(
    pep.LongEncryptedAttribute.deserialize(cipher), keys.secret
  ).toStringPadded();
  assert.equal(decrypt(encrypt(first), repeated), message);
  const targetCipher = encrypt(second);
  assert.equal(decrypt(targetCipher, derive(target)), message);
});

test('two independent proxy processes and adverse cases', { timeout: 90000 }, async t => {
  const text = 'Synthetic work A: 17+25=42';
  let openingA, openingB;
  const a = await pilot(text, (recovered, opening) => {
    assert.deepEqual(recovered, Buffer.from(text));
    openingA = opening;
  });
  const b = await pilot('Synthetic work B: 17+26=43', (_, opening) => {
    openingB = opening;
  });
  assert.ok(openingA && openingB);
  const { bundle, trust, agentPublic } = a;
  const run = (x = bundle, pins = trust, key = agentPublic) => verifyPublic(x, pins, key);
  const reject = fn => assert.throws(fn);
  await t.test('reconstruct without decryption keys', () => {
    assert.equal(bundle.proofs.length, 2);
    assert.notEqual(trust.pins[0], trust.pins[1]);
    assert.notEqual(a.publicId, b.publicId);
    assert.equal(bundle.source, SOURCE);
    assert.equal(bundle.target, TARGET);
    const mid = rawStep(bundle.original, bundle.proofs[0], trust.pins[0]);
    const end = rawStep(mid, bundle.proofs[1], trust.pins[1]);
    assert.equal(run(), end);
    assert.notEqual(mid, bundle.original);
    assert.notEqual(mid, end);
    assert.equal(verifyArtifact(Buffer.from(text), trust, agentPublic, openingA), true);
    assert.equal(verify(null, Buffer.from(text), agentPublic,
      Buffer.from(openingA.signature, 'base64')), true);
  });
  await t.test('separate public verifier reconstructs and rejects altered proofs', async () => {
    assert.equal(await verifyPublicProcess(bundle, trust, agentPublic), run());
    for (let i = 0; i < 2; i++) {
      const proofs = [...bundle.proofs];
      proofs[i] = mutateProof(proofs[i]);
      await assert.rejects(verifyPublicProcess({ ...bundle, proofs }, trust, agentPublic));
    }
    await assert.rejects(verifyPublicProcess({ ...bundle, opening: openingA }, trust, agentPublic));
    await assert.rejects(verifyPublicProcess(bundle, { ...trust, salt: openingA.salt }, agentPublic));
    await assert.rejects(verifyPublicProcess(bundle, trust, generateKeyPairSync('ed25519').privateKey));
  });
  await t.test('public records exclude recipient opening and plaintext signature', () => {
    assert.deepEqual(Object.keys(a).sort(), ['agentPublic', 'bundle', 'publicId', 'trust']);
    assert.deepEqual(Object.keys(trust).sort(),
      ['bindingSignature', 'cipherDigest', 'pins', 'source', 'target', 'workDigest', 'workId']);
    const published = JSON.stringify(a);
    for (const value of [text, openingA.salt, openingA.signature]) {
      assert.equal(published.includes(value), false);
    }
    assert.equal(verify(null, Buffer.from(text), agentPublic,
      Buffer.from(trust.bindingSignature, 'base64')), false);
    reject(() => verifyArtifact(Buffer.from(text), trust, agentPublic));
    reject(() => run(bundle, { ...trust, salt: openingA.salt }));
    reject(() => run(bundle, { ...trust, signature: openingA.signature }));
  });
  await t.test('recipient rejects substituted openings and malformed signatures', () => {
    const original = Buffer.from(text);
    for (const opening of [openingB,
      { ...openingA, salt: openingB.salt },
      { ...openingA, signature: openingB.signature },
      { ...openingA, signature: openingA.signature + '!' },
      { ...openingA, salt: '00' },
      { ...openingA, extra: true }]) {
      reject(() => verifyArtifact(original, trust, agentPublic, opening));
    }
  });
  await t.test('wrong original ciphertext including raw proof check', () => {
    reject(() => run({ ...bundle, original: b.bundle.original }));
    reject(() => rawStep(b.bundle.original, bundle.proofs[0], trust.pins[0]));
  });
  await t.test('wrong trusted commitment including raw proof check', () => {
    reject(() => run(bundle, { ...trust, pins: [...trust.pins].reverse() }));
    reject(() => rawStep(bundle.original, bundle.proofs[0], trust.pins[1]));
  });
  await t.test('tampered proof at either stage', () => {
    for (let i = 0; i < 2; i++) {
      const proofs = [...bundle.proofs];
      proofs[i] = mutateProof(proofs[i]);
      reject(() => run({ ...bundle, proofs }));
      const substituted = [...bundle.proofs];
      substituted[i] = b.bundle.proofs[i];
      reject(() => run({ ...bundle, proofs: substituted }));
    }
  });
  await t.test('reordered, omitted, duplicated and additional proofs', () => {
    const [p, q] = bundle.proofs;
    for (const proofs of [[q,p], [p], [q], [], [p,p], [p,q,p]]) {
      reject(() => run({ ...bundle, proofs }));
    }
  });
  await t.test('strict routing and no supplied pins or output', () => {
    for (const change of [{ source: TARGET }, { target: SOURCE },
      { workId: b.trust.workId }, { pins: trust.pins }, { output: run() }]) {
      reject(() => run({ ...bundle, ...change }));
    }
  });
  await t.test('different artifact, signature, signer and binding', () => {
    reject(() => verifyArtifact(Buffer.from(text + '!'), trust, agentPublic, openingA));
    reject(() => run(b.bundle));
    reject(() => run(bundle, { ...trust, signature: openingB.signature }));
    reject(() => run(bundle, { ...trust, bindingSignature: b.trust.bindingSignature }));
    reject(() => run(bundle, trust, generateKeyPairSync('ed25519').publicKey));
    reject(() => run(bundle, { ...trust, workDigest: b.trust.workDigest }));
  });
});

test('recipient validates maximum-length escaped synthetic artifact', { timeout: 90000 }, async () => {
  const text = String.fromCharCode(34, 92).repeat(128);
  let checked = false;
  await pilot(text, recovered => {
    assert.deepEqual(recovered, Buffer.from(text));
    checked = true;
  });
  assert.equal(checked, true);
});

test('reject invalid synthetic input before spawning', async () => {
  for (const x of ['', 'a'.repeat(257), 'a\0b', 'line\nbreak']) {
    await assert.rejects(pilot(x));
  }
});
