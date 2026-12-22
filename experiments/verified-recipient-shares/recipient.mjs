// SPDX-License-Identifier: MIT
import { createHash, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import {
  AttributeSessionKeyShare, BlindedAttributeGlobalSecretKey,
  BlindingCommitment, BlindingFactor, DistributedTranscryptor, EncryptionContext,
  ElGamal, GroupElement, LongAttribute, ScalarNonZero,
  LongEncryptedAttribute, RekeyFactorCommitment, RekeyingSecret,
  SessionKeyShareProof, VerifiableRekey2Batch,
  decryptLongAttribute, encryptLongAttribute, makeAttributeRekeyFactor,
  makeAttributeSessionKey, makeDistributedAttributeGlobalKeys
} from '@nolai/libpep-wasm';

export const VERSION = '0.15.1';
const LIMIT = 2_000_000;
const PROOF_LIMIT = 500_000;
const ROLES = ['alpha', 'beta'];
const CONTEXTS = ['source', 'recipient'];

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function string(value, max = LIMIT) {
  check(typeof value === 'string' && value.length > 0 && value.length <= max, 'invalid string');
  return value;
}

function hex(value) {
  check(/^[0-9a-f]{64}$/.test(string(value, 64)), 'invalid canonical hex');
  return value;
}

function point(value) {
  hex(value);
  check(value !== '00'.repeat(32), 'identity group point');
  check(GroupElement.fromHex(value).toHex() === value, 'invalid group point');
  return value;
}

function shape(value, names) {
  check(value !== null && typeof value === 'object' && !Array.isArray(value), 'object required');
  const fields = Object.keys(value);
  check(fields.length === names.length && fields.every((field, i) => field === names[i]), 'unexpected fields or field order');
  return value;
}

function parse(text, max = LIMIT) {
  string(text, max);
  const value = JSON.parse(text);
  check(JSON.stringify(value) === text, 'noncanonical or duplicate JSON');
  return value;
}

function digest(text) {
  return createHash('sha256').update(string(text), 'utf8').digest('hex');
}

function freeze(value) {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function contextName(work, label) {
  check(CONTEXTS.includes(label), 'invalid context label');
  return digest(`astra/${VERSION}/${hex(work)}/${label}`);
}

function scalar(seed, context) {
  const bytes = new Uint8Array(Buffer.from(string(seed, 256), 'utf8'));
  return makeAttributeRekeyFactor(new RekeyingSecret(bytes), new EncryptionContext(string(context, 256))).scalar();
}

// Establish the installed serializer's representation from a trusted scalar.
// Never select a representation based on an incoming proof or manifest.
export function conformance(seed, context) {
  const expected = point(GroupElement.G().mul(scalar(seed, context)).toHex());
  const pin = string(RekeyFactorCommitment.fromScalar(scalar(seed, context)).toJSON(), 256);
  const value = parse(pin, 256);
  const representation = typeof value === 'string' ? 'string' : 'object';
  const actual = representation === 'string' ? value : shape(value, ['commitment']).commitment;
  check(point(actual) === expected, 'factor commitment does not encode the individual point');
  check(RekeyFactorCommitment.fromJSON(pin).toJSON() === pin, 'factor commitment round trip');
  return freeze({ representation, pin, pointHex: expected });
}

function factor(pin, representation) {
  shape(pin, ['pin', 'pointHex']);
  const value = parse(pin.pin, 256);
  const actual = representation === 'string' ? value : shape(value, ['commitment']).commitment;
  check(point(actual) === point(pin.pointHex), 'factor point mismatch');
  const result = RekeyFactorCommitment.fromJSON(pin.pin);
  check(result.toJSON() === pin.pin, 'noncanonical factor commitment');
  return result;
}

function blinding(pin) {
  point(parse(pin, 256));
  const result = BlindingCommitment.fromJSON(pin);
  check(result.toJSON() === pin, 'noncanonical blinding commitment');
  return result;
}

function blocks(serialized) {
  const parts = string(serialized, 500_000).split('|');
  check(parts.length > 0 && parts.length <= 1024, 'invalid block count');
  return parts.map(part => {
    check(/^[A-Za-z0-9+/_-]+={0,2}$/.test(string(part, 1024)), 'invalid ciphertext encoding');
    const ciphertext = ElGamal.fromBase64(part);
    check(ciphertext != null, 'invalid ciphertext block');
    check(ciphertext.toBase64() === part, 'noncanonical ciphertext block');
    const fresh = ElGamal.fromBase64(part);
    check(fresh != null, 'invalid ciphertext block');
    return fresh;
  });
}

function longCipher(serialized) {
  blocks(serialized);
  const value = LongEncryptedAttribute.deserialize(serialized);
  check(value.serialize() === serialized, 'noncanonical long ciphertext');
  return value;
}

function shareProof(text) {
  const object = shape(parse(text, 8192), ['proof']);
  string(object.proof, 8000);
  const proof = SessionKeyShareProof.fromJSON(text);
  check(proof.toJSON() === text, 'noncanonical share proof');
  return proof;
}

function batchProof(text) {
  parse(text, PROOF_LIMIT);
  const proof = VerifiableRekey2Batch.fromJSON(text);
  check(proof.toJSON() === text, 'noncanonical batch proof');
  return proof;
}

function share(value) {
  const encoded = hex(value);
  const result = AttributeSessionKeyShare.fromHex(encoded);
  check(result != null, 'invalid share');
  check(result.toHex() === value, 'noncanonical share');
  const fresh = AttributeSessionKeyShare.fromHex(encoded);
  check(fresh != null, 'invalid share');
  return fresh;
}

export function verifyActualShare(value, proofText, blind, pointHex) {
  check(shareProof(proofText).verifyAttributeShare(
    share(value), blinding(blind), GroupElement.fromHex(point(pointHex))
  ) === true, 'actual share verification failed');
}

export function reconstruct(input, proofText, role, representation) {
  const from = () => factor(role.source, representation);
  const to = () => factor(role.recipient, representation);
  check(batchProof(proofText).verifyFactor(from(), to()) === true, 'factor verification failed');
  check(batchProof(proofText).verify(blocks(input), from(), to()) === true, 'batch verification failed');
  const result = batchProof(proofText).verifiedReconstruct(blocks(input), from(), to());
  check(Array.isArray(result) && result.length === input.split('|').length, 'reconstruction failed');
  const output = result.map(item => item.toBase64()).join('|');
  longCipher(output);
  return output;
}

function keys(blindedHex, values) {
  return makeAttributeSessionKey(
    BlindedAttributeGlobalSecretKey.fromHex(blindedHex), values.map(value => share(value))
  );
}

function issue(proxy, context) {
  const [value, proof] = proxy.attributeSessionKeyShareWithProof(new EncryptionContext(string(context, 256)));
  return { value: hex(value.toHex()), proof: string(proof.toJSON(), 8192) };
}

function endpointKeys(privateText, endpoint, roles, proofs, expectedPublic) {
  check(CONTEXTS.includes(endpoint), 'invalid endpoint');
  const local = shape(parse(privateText, 8192), ['blindedHex', 'deliveries']);
  hex(local.blindedHex);
  check(Array.isArray(local.deliveries) && local.deliveries.length === ROLES.length, 'invalid deliveries');
  check(Array.isArray(proofs) && proofs.length === ROLES.length, 'invalid share proof count');
  const values = ROLES.map((name, index) => {
    const role = roles[index];
    const delivery = shape(local.deliveries[index], ['role', endpoint]);
    check(role.role === name && delivery.role === name, 'role mismatch');
    verifyActualShare(delivery[endpoint], proofs[index], role.blinding, role[endpoint].pointHex);
    return delivery[endpoint];
  });
  const result = keys(local.blindedHex, values);
  check(point(result.public[0].toHex()) === point(expectedPublic), `wrong ${endpoint} key`);
  return result;
}

// Trusted source boundary. Only source deliveries enter this operation.
export function verifySource(sourcePrivateText, anchor, sourceProofs) {
  const m = parse(anchor.manifest, 20_000);
  validateManifest(m);
  const result = endpointKeys(sourcePrivateText, 'source', m.roles, sourceProofs, m.sourcePublic);
  return result.public[0].toHex();
}

function validateManifest(m) {
  shape(m, ['version', 'artifact', 'work', 'sourceDigest', 'sourceContext', 'recipientContext', 'sourcePublic', 'recipientPublic', 'representation', 'roles']);
  check(m.version === VERSION, 'version mismatch');
  hex(m.artifact);
  hex(m.work);
  hex(m.sourceDigest);
  check(m.sourceContext === contextName(m.work, 'source') && m.recipientContext === contextName(m.work, 'recipient'), 'context mismatch');
  check(m.sourceContext !== m.recipientContext, 'identical contexts');
  check(point(m.sourcePublic) !== point(m.recipientPublic), 'identical session keys');
  check(['string', 'object'].includes(m.representation), 'unknown commitment representation');
  check(Array.isArray(m.roles) && m.roles.length === 2, 'two roles required');
  m.roles.forEach((role, index) => {
    shape(role, ['role', 'blinding', 'source', 'recipient']);
    check(role.role === ROLES[index], 'role mismatch');
    blinding(role.blinding);
    factor(role.source, m.representation);
    factor(role.recipient, m.representation);
    check(role.source.pointHex !== role.recipient.pointHex, 'identical context factors');
  });
  check(m.roles[0].blinding !== m.roles[1].blinding, 'duplicate blinding');
  for (const context of CONTEXTS) {
    check(m.roles[0][context].pointHex !== m.roles[1][context].pointHex, 'duplicate rekey factor');
  }
}

// Trusted synthetic harness only. Never deliver this entire return value to an endpoint.
export function createPilot() {
  const fresh = () => randomBytes(32).toString('hex');
  const work = fresh();
  const artifact = fresh();
  const contexts = CONTEXTS.map(label => contextName(work, label));
  const seeds = ROLES.map(() => ({ pseudo: fresh(), rekey: fresh() }));
  check(new Set(seeds.flatMap(seed => [seed.pseudo, seed.rekey])).size === 4, 'duplicate seed');
  const [, blinded, factors] = makeDistributedAttributeGlobalKeys(2);
  const blindedHex = blinded.toHex();
  const factorHex = factors.map(value => value.toHex());
  check(factorHex.length === 2, 'global setup failed');
  const proxy = index => new DistributedTranscryptor(
    seeds[index].pseudo, seeds[index].rekey, BlindingFactor.fromHex(hex(factorHex[index]))
  );
  const representation = conformance(seeds[0].rekey, contexts[0]).representation;
  const roles = ROLES.map((role, index) => {
    const pins = contexts.map(context => {
      const result = conformance(seeds[index].rekey, context);
      check(result.representation === representation, 'inconsistent serializer');
      return { pin: result.pin, pointHex: result.pointHex };
    });
    const blind = new BlindingCommitment(ScalarNonZero.fromHex(hex(factorHex[index]))).toJSON();
    blinding(blind);
    return { role, blinding: blind, source: pins[0], recipient: pins[1] };
  });

  // Separate trusted provisioning pass. No submitted proof supplies an expected key.
  const provision = context => keys(blindedHex, ROLES.map((_, index) =>
    issue(proxy(index), context).value
  ));
  const sourcePublic = point(provision(contexts[0]).public[0].toHex());
  const recipientPublic = point(provision(contexts[1]).public[0].toHex());
  check(sourcePublic !== recipientPublic, 'identical session keys');
  const sourceIssues = ROLES.map((_, index) => issue(proxy(index), contexts[0]));
  const recipientIssues = ROLES.map((_, index) => issue(proxy(index), contexts[1]));
  const sourcePrivateText = JSON.stringify({ blindedHex, deliveries: ROLES.map((role, i) => ({ role, source: sourceIssues[i].value })) });
  const privateText = JSON.stringify({ blindedHex, deliveries: ROLES.map((role, i) => ({ role, recipient: recipientIssues[i].value })) });
  const sourceProofs = sourceIssues.map(item => item.proof);
  // Validate actual source scalars against the independently constructed pins before encryption.
  const sourceKeys = endpointKeys(sourcePrivateText, 'source', roles, sourceProofs, sourcePublic);
  const payload = { artifact, work, salt: randomBytes(32).toString('hex'), data: 'Verified Recipient Shares synthetic work' };
  const signing = generateKeyPairSync('ed25519');
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), signing.privateKey).toString('base64');
  const original = JSON.stringify({ payload, signature });
  const source = encryptLongAttribute(LongAttribute.fromStringPadded(original), sourceKeys.public).serialize();
  longCipher(source);
  const manifest = { version: VERSION, artifact, work, sourceDigest: digest(source), sourceContext: contexts[0], recipientContext: contexts[1], sourcePublic, recipientPublic, representation, roles };
  validateManifest(manifest);
  const anchor = freeze({ manifest: JSON.stringify(manifest), signingPublic: signing.publicKey.export({ type: 'spki', format: 'pem' }) });
  let current = source;
  const steps = ROLES.map((role, index) => {
    const proof = VerifiableRekey2Batch.newProof(
      blocks(current), scalar(seeds[index].rekey, contexts[0]), scalar(seeds[index].rekey, contexts[1])
    ).toJSON();
    current = reconstruct(current, proof, roles[index], representation);
    return { role, from: contexts[0], to: contexts[1], sourceProof: sourceProofs[index], recipientProof: recipientIssues[index].proof, proof };
  });
  const packageText = JSON.stringify({ manifest, source, steps });
  string(packageText);
  return { packageText, anchor, privateText, sourcePrivateText, original };
}

// Public verification authenticates the transform and proof statements only.
// It cannot establish which private scalars an endpoint actually received.
export function verifyTransform(packageText, anchor) {
  const packet = shape(parse(packageText), ['manifest', 'source', 'steps']);
  check(JSON.stringify(packet.manifest) === string(anchor.manifest, 20_000), 'manifest anchor mismatch');
  const m = parse(anchor.manifest, 20_000);
  validateManifest(m);
  check(digest(packet.source) === m.sourceDigest, 'source digest mismatch');
  longCipher(packet.source);
  check(Array.isArray(packet.steps) && packet.steps.length === 2, 'invalid proof count');
  let current = packet.source;
  for (let index = 0; index < 2; index++) {
    const role = m.roles[index];
    const step = shape(packet.steps[index], ['role', 'from', 'to', 'sourceProof', 'recipientProof', 'proof']);
    check(step.role === role.role, 'role mismatch');
    check(step.from === m.sourceContext && step.to === m.recipientContext, 'context mismatch');
    for (const context of CONTEXTS) {
      check(shareProof(step[context + 'Proof']).verify(
        blinding(role.blinding), GroupElement.fromHex(point(role[context].pointHex))
      ) === true, 'public share proof failed');
    }
    current = reconstruct(current, step.proof, role, m.representation);
  }
  return current;
}

export function receive(packageText, anchor, privateText) {
  const current = verifyTransform(packageText, anchor);
  const m = parse(anchor.manifest, 20_000);
  const proofs = parse(packageText).steps.map(step => step.recipientProof);
  const target = endpointKeys(privateText, 'recipient', m.roles, proofs, m.recipientPublic);
  const clear = decryptLongAttribute(longCipher(current), target.secret).toStringPadded();
  const envelope = shape(parse(clear, 8192), ['payload', 'signature']);
  const payload = shape(envelope.payload, ['artifact', 'work', 'salt', 'data']);
  check(payload.artifact === m.artifact && payload.work === m.work, 'signed identity mismatch');
  hex(payload.salt);
  string(payload.data, 4096);
  const signature = Buffer.from(string(envelope.signature, 88), 'base64');
  check(signature.length === 64 && signature.toString('base64') === envelope.signature, 'invalid signature encoding');
  check(verify(null, Buffer.from(JSON.stringify(payload)), anchor.signingPublic, signature), 'signature verification failed');
  return clear;
}
