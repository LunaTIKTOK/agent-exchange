// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createDidWbaDocument, DidProfile, generateRfc9421OriginProof, VM_KEY_AUTH } from '@awiki/anp-typescript-sdk';
import { EXEC, RULE, authenticated, execution, hash, parse, signed, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { verifyOriginBinding } from './origin-binding.mjs';

const now = Math.floor(Date.now() / 1000);
const created = now - 10;
const expires = now + 60;
const artifact = Buffer.from('synthetic work evidence\n');
const worker = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const pem = pair => pair.publicKey.export({ type: 'spki', format: 'pem' });
const iso = ms => new Date(ms).toISOString();

function attachment(attachment_id, mime_type, bytes, object_uri) {
  return { attachment_id, mime_type, size: String(bytes.length), digest: { alg: 'sha-256', value_b64u: hash(bytes) }, access_info: { object_uri }, encryption_info: { mode: 'none' } };
}

async function fixture(domain = 'sender.example') {
  const { didDocument: doc, keys } = await createDidWbaDocument(domain, {
    didProfile: DidProfile.E1, pathSegments: ['sender'], enableE2ee: false
  });
  const auth = doc.authentication[0];
  const keyId = typeof auth === 'string' ? auth : auth.id;
  assert.ok(keyId.startsWith(doc.id + '#'));
  const key = keys[keyId.slice(doc.id.length + 1)] ?? keys[VM_KEY_AUTH];
  assert.ok(key?.privateKeyPem, 'missing generated authentication key');
  const local = attachment('artifact', 'text/plain', artifact, 'https://fixtures.invalid/artifact');
  const expectedExecution = [EXEC, 'worker-1', 'task-1', 1, 'mandate-1', 'operation-1', RULE, hash(artifact), 'message-1', local];
  const policy = { didDocument: doc, senderDid: doc.id, recipientDid: 'did:wba:buyer.example', messageId: 'message-1', operationId: 'operation-1', artifactId: 'artifact', envelopeId: 'execution', artifactUri: 'https://objects.example/work/artifact.txt', envelopeUri: 'https://objects.example/work/execution.json', workerPem: pem(worker), expectedExecution };
  const envelope = wire(signed(expectedExecution, worker.privateKey));
  async function packet(change = () => {}, bytes = envelope, interval = {}, signingKey = key.privateKeyPem) {
    const method = 'direct.send';
    const meta = { profile: 'anp.direct.base.v1', security_profile: 'transport-protected', sender_did: doc.id, target: { kind: 'agent', did: policy.recipientDid }, operation_id: policy.operationId, message_id: policy.messageId, created_at: iso(now * 1000), content_type: 'application/anp-attachment-manifest+json' };
    const body = { payload: { attachments: [attachment('artifact', 'text/plain', artifact, policy.artifactUri), attachment('execution', 'application/json', bytes, policy.envelopeUri)] } };
    change(meta, body.payload.attachments);
    const origin_proof = await generateRfc9421OriginProof(method, meta, body, signingKey, keyId, { created, expires, nonce: 'synthetic-nonce-0001', ...interval });
    return { method, meta, body, origin_proof };
  }
  return { policy, envelope, packet, signingKey: key.privateKeyPem };
}

test('offline sender endorsement of exact work evidence', async t => {
  const { policy, envelope, packet } = await fixture();
  const good = await packet();
  const verify = (p = good, a = artifact, e = envelope, buyer = policy, time = now) => verifyOriginBinding(wire(p), a, e, buyer, time);
  assert.equal(await verify(), true);
  assert.equal(await verify(), true, 'read-only verification does not consume a nonce');
  await t.test('verification clock boundaries', async () => {
    const early = await packet(m => { m.created_at = iso(created * 1000); });
    const at = time => verify(early, artifact, envelope, policy, time);
    assert.equal(await at(created), true);
    assert.equal(await at(expires - 1), true);
    await assert.rejects(at(created - 1), /outside signed interval/);
    await assert.rejects(at(expires), /outside signed interval/);
    await assert.rejects(verify(good, artifact, envelope, policy, created), /created_at after verification clock/);
  });
  await t.test('signed created_at millisecond boundaries', async () => {
    const at = ms => packet(m => { m.created_at = iso(ms); });
    assert.equal(await verify(await at(created * 1000)), true);
    assert.equal(await verify(await at(now * 1000 + 999)), true);
    await assert.rejects(verify(await at((now + 1) * 1000)), /created_at after verification clock/);
    const last = await at(expires * 1000 - 1);
    await assert.rejects(verify(last), /created_at after verification clock/);
    assert.equal(await verify(last, artifact, envelope, policy, expires - 1), true);
    await assert.rejects(verify(await at(created * 1000 - 1)), /created_at outside signed interval/);
    await assert.rejects(verify(await at(expires * 1000)), /created_at outside signed interval/);
  });
  await t.test('120-second lifetime limit', async () => {
    const lifetime = seconds => packet(undefined, envelope, { expires: created + seconds });
    assert.equal(await verify(await lifetime(120)), true);
    await assert.rejects(verify(await lifetime(121)), /invalid proof lifetime/);
  });
  await t.test('proof absent or signed metadata modified', async () => {
    const missing = structuredClone(good);
    delete missing.origin_proof;
    await assert.rejects(verify(missing), /unexpected fields/);
    const changed = structuredClone(good);
    changed.meta.created_at = iso((now - 1) * 1000);
    await assert.rejects(verify(changed), /invalid origin proof/);
  });
  await t.test('valid different sender and spoofed original key ID', async () => {
    const alternate = await fixture('alternate.example');
    assert.notEqual(alternate.policy.senderDid, policy.senderDid);
    const genuine = await alternate.packet(undefined, envelope);
    assert.equal(await verify(genuine, artifact, envelope, alternate.policy), true);
    await assert.rejects(verify(genuine), /wrong endpoints/);
    const spoofed = await packet(undefined, envelope, {}, alternate.signingKey);
    assert.deepEqual(spoofed.meta, good.meta);
    assert.deepEqual(spoofed.body, good.body);
    await assert.rejects(verify(spoofed), /invalid origin proof/);
  });
  await t.test('origin proof covers transport URIs after signing', async () => {
    for (const [index, pin] of [[0, 'artifactUri'], [1, 'envelopeUri']]) {
      const uri = 'https://objects.example/changed/' + index;
      const buyer = { ...policy, [pin]: uri };
      const change = (_, a) => { a[index].access_info.object_uri = uri; };
      const fresh = await packet(change);
      assert.equal(await verify(fresh, artifact, envelope, buyer), true);
      const tampered = structuredClone(good);
      change(tampered.meta, tampered.body.payload.attachments);
      await assert.rejects(verify(tampered, artifact, envelope, buyer), /invalid origin proof/);
    }
  });
  await t.test('invalid object URI even when signed and pinned', async () => {
    for (const [uri, error] of [
      ['http://objects.example/work', /HTTPS required/],
      ['https://[', /invalid object URI/],
      ['https://user@objects.example/work', /invalid object URI/],
      ['https://objects.example/work#fragment', /invalid object URI/],
      ['https://fixtures.invalid/artifact', /invalid object URI/]
    ]) {
      const p = await packet((_, a) => { a[0].access_info.object_uri = uri; });
      await assert.rejects(verify(p, artifact, envelope, { ...policy, artifactUri: uri }), error);
    }
  });
  await t.test('malformed and corrupt bytes', async () => {
    const malformedPacket = Buffer.from('{');
    const sameFailure = fn => {
      try { fn(); } catch (error) {
        return { name: error.name, message: error.message };
      }
      assert.fail('negative control unexpectedly succeeded');
    };
    await assert.rejects(verifyOriginBinding(malformedPacket, artifact, envelope, policy, now), sameFailure(() => parse(malformedPacket)));
    for (const bytes of [artifact, envelope]) {
      const bad = Buffer.from(bytes);
      bad[0] ^= 1;
      await assert.rejects(bytes === artifact ? verify(good, bad) : verify(good, artifact, bad), /attachment bytes mismatch/);
    }
    const malformed = Buffer.from('[]');
    const expectedError = sameFailure(() => authenticated(parse(malformed), policy.workerPem, execution));
    await assert.rejects(verify(await packet(undefined, malformed), artifact, malformed), expectedError);
  });
  for (const [name, change, error] of [
    ['securityProfile', m => { m.security_profile = 'unsupported'; }, /wrong direct profile/],
    ['recipient', m => { m.target.did = 'did:wba:other.example'; }, /wrong endpoints/],
    ['message', m => { m.message_id = 'message-2'; }, /wrong message context/],
    ['operation', m => { m.operation_id = 'operation-2'; }, /wrong message context/],
    ['duplicate', (_, a) => { a[1].attachment_id = a[0].attachment_id; }, /attachment role mismatch/],
    ['swapped', (_, a) => { a.reverse(); }, /attachment role mismatch/],
    ['artifactUri', (_, a) => { a[0].access_info.object_uri = 'https://objects.example/other'; }, /object URI mismatch/],
    ['envelopeUri', (_, a) => { a[1].access_info.object_uri = 'https://objects.example/other'; }, /object URI mismatch/],
    ['length', (_, a) => { a[0].size = '01'; }, /attachment bytes mismatch/],
    ['digest', (_, a) => { a[1].digest.value_b64u = hash(artifact); }, /attachment bytes mismatch/],
    ['encryption', (_, a) => { a[0].encryption_info.mode = 'unsupported'; }, /unsupported attachment/]
  ]) await t.test('fresh sender proof with wrong ' + name, async () => {
    await assert.rejects(verify(await packet(change)), error);
  });
  await t.test('independent sender and execution pins', async () => {
    await assert.rejects(verify(good, artifact, envelope, { ...policy, senderDid: 'did:wba:other.example' }), /sender document mismatch/);
    const expectedExecution = structuredClone(policy.expectedExecution);
    expectedExecution[3]++;
    await assert.rejects(verify(good, artifact, envelope, { ...policy, expectedExecution }), /unexpected execution/);
  });
  await t.test('sender endorses a different worker key', async () => {
    const wrong = wire(signed(policy.expectedExecution, other.privateKey));
    const endorsed = await packet(undefined, wrong);
    await assert.rejects(verify(endorsed, artifact, wrong), /invalid signature/);
    assert.equal(await verify(endorsed, artifact, wrong, { ...policy, workerPem: pem(other) }), true);
  });
});
