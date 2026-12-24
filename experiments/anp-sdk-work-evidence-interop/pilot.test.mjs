import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { createAwikiImClient, createDidWbaDocument, DidProfile } from '@awiki/anp-typescript-sdk';
import { EXEC, RULE, encode, hash, parse, signed, verifiedResult, wire } from '../anp-work-evidence-pilot/profile.mjs';
import { receive } from '../anp-work-evidence-pilot/receiver.mjs';
import { downloadEvidence } from './adapter.mjs';

const auth = 'https://auth-control.awiki.test';
const home = 'https://messages.awiki.test';
const pub = 'https://public-messages.awiki.test';
const remote = 'https://remote-message.awiki.test';
const objects = 'https://objects.awiki.test';
const attachmentId = 'att-incoming';
const criterion = Buffer.from('green');
const payloads = new Map([['msg-a', Buffer.from('green')], ['msg-b', Buffer.from('amber')]]);
const objectUri = mid => `${objects}/objects/${mid}`;
const context = messageId => ({ messageId, attachmentId });
const scope = ['task-1', 1, 'mandate-1', 'operation-1'];

function keys() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pub: publicKey.export({ type: 'spki', format: 'pem' }), priv: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

function manifest(mid, data, uri) {
  return { attachment_id: attachmentId, mime_type: 'text/plain', size: String(data.length), digest: { alg: 'sha-256', value_b64u: hash(data) }, access_info: { object_uri: uri }, encryption_info: { mode: 'none' } };
}

// Protocol fields based on the upstream @awiki/anp-typescript-sdk 0.9.5
// FakeAwikiService test excerpt and supplied SDK runtime excerpts (Apache-2.0).
// Local fixture implementation.
function service() {
  const { didDocument } = createDidWbaDocument('awiki.test', {
    pathSegments: ['bob'], didProfile: DidProfile.E1, enableE2ee: false,
    domain: 'awiki.test', challenge: 'synthetic-pilot-bob',
    services: [{ id: '#message', type: 'ANPMessageService', serviceEndpoint: `${remote}/im/rpc`, serviceDid: 'did:wba:remote-message.awiki.test', profiles: ['anp.attachment.v1'], securityProfiles: ['transport-protected'], priority: 1 }]
  });
  const didPath = didDocument.id.split(':').slice(3).map(segment => encodeURIComponent(segment)).join('/');
  const didUrl = `https://awiki.test/${didPath}/did.json`;
  const calls = [];
  const pending = new Set();
  let alice;
  const fake = { calls, corrupt: false, async fetch(input, init = {}) {
    const url = new URL(input instanceof Request ? input.url : input).href;
    const method = init.method ?? (input instanceof Request ? input.method : 'GET');
    if (method === 'GET') {
      if (url === didUrl) return Response.json(didDocument);
      for (const [mid, data] of payloads) {
        if (url !== objectUri(mid)) continue;
        assert.ok(pending.delete(mid), 'GET without matching ticket');
        calls.push(['GET', mid, url]);
        return new Response(fake.corrupt ? Buffer.from('xxxxx') : data);
      }
      throw Error(`unexpected GET ${url}`);
    }
    assert.equal(method, 'POST');
    const rpc = JSON.parse(String(init.body));
    assert.equal(rpc.jsonrpc, '2.0');
    const reply = result => Response.json({ jsonrpc: '2.0', id: rpc.id, result, error: null });
    const p = rpc.params;
    if (rpc.method === 'send_otp') {
      assert.equal(url, `${auth}/user-service/v1/handle/rpc`);
      return reply({ ok: true, retry_after_seconds: 60, retry_at: '2099-01-01T00:00:00Z' });
    }
    if (rpc.method === 'register') {
      assert.equal(url, `${auth}/user-service/v1/did-auth/rpc`);
      alice = p.did_document.id;
      return reply({ state: 'registered', did: alice, user_id: 'fixture-1', message: 'Registered', access_token: 'fixture-only', handle: 'alice', domain: 'awiki.test', full_handle: 'alice.awiki.test', binding_generation: '1' });
    }
    if (url === `${home}/im/rpc` && rpc.method === 'inbox.get' && alice) {
      return reply({ messages: Array.from(payloads, ([mid, data]) => ({
        id: mid, sender_did: didDocument.id, receiver_did: alice,
        content_type: 'application/anp-attachment-manifest+json', sent_at: '2026-08-14T00:03:30Z',
        content: { attachments: [{ ...manifest(mid, data, objectUri(mid)), filename: 'tiny.txt' }], primary_attachment_id: attachmentId }
      })) });
    }
    if (url === `${home}/im/rpc` && rpc.method === 'group.list' && alice) {
      return reply({ groups: [] });
    }
    if (url === `${home}/im/rpc` && rpc.method === 'attachment.get_download_ticket') {
      assert.deepEqual(p.meta.target, { kind: 'service', did: 'did:wba:remote-message.awiki.test' });
      const b = p.body;
      assert.ok(alice && payloads.has(b.message_id));
      assert.equal(b.attachment_id, attachmentId);
      assert.equal(b.object_uri, objectUri(b.message_id));
      assert.equal(b.requester_did, alice);
      assert.equal(b.message_target_did, alice);
      assert.equal(b.message_security_profile, 'transport-protected');
      calls.push(['ticket', b.message_id, b.attachment_id, b.object_uri]);
      pending.add(b.message_id);
      return reply({ download_ticket_b64u: encode('fixture-ticket'), expires_at: '2099-01-01T00:00:00Z', ticket_binding: { attachment_id: b.attachment_id, object_uri: b.object_uri, requester_did: alice, message_id: b.message_id, message_security_profile: b.message_security_profile, message_target_did: alice } });
    }
    throw Error(`unexpected RPC ${url} ${rpc.method}`);
  } };
  return fake;
}

async function setup(t) {
  const tempRoot = await realpath(resolve(tmpdir()));
  const dir = await mkdtemp(join(tempRoot, 'anp-pilot-'));
  async function verifyTempDir() {
    const resolvedDir = await realpath(dir);
    assert.equal(resolvedDir, resolve(dir));
    assert.equal(dirname(resolvedDir), tempRoot);
    assert.match(basename(resolvedDir), /^anp-pilot-[A-Za-z0-9]{6}$/);
  }
  await verifyTempDir();
  t.after(async () => {
    await verifyTempDir();
    await rm(dir, { recursive: true, force: true });
  });
  const fake = service();
  const client = createAwikiImClient({ userServiceUrl: auth, userServiceDomain: 'awiki.test', messageServiceUrl: home, messageServicePublicUrl: pub, messageServiceDid: 'did:wba:home.awiki.test', attachmentMaxBytes: 1024, allowedAttachmentOrigins: ['https://awiki.test', objects, pub, remote], statePath: join(dir, 'identity.json'), fetch: fake.fetch });
  t.after(async () => { if (typeof client.dispose === 'function') await client.dispose(); });
  const registration = { handle: 'alice.awiki.test', phone: '+12025550123' };
  await client.sendRegistrationOtp(registration);
  await client.registerIdentity({ ...registration, otp: '123456' });
  await client.listConversations();
  const buyer = keys(), worker = keys();
  function submit(mid, data = payloads.get(mid)) {
    const statement = [EXEC, 'worker', ...scope, RULE, hash(criterion), mid, manifest(mid, data, `https://fixtures.invalid/${attachmentId}`)];
    return wire(signed(statement, worker.priv));
  }
  function download(mid, envelope = submit(mid)) {
    return downloadEvidence(client, context(mid), envelope, worker.pub);
  }
  function decide(mid, request) {
    const policy = wire(['buyer', buyer.pub, 'worker', worker.pub, ...scope, mid, attachmentId, RULE, hash(criterion), encode(criterion), 1, 100, false]);
    const receipt = receive(join(dir, 'buyer.db'), policy, buyer.priv, request, 50);
    return verifiedResult(parse(receipt), buyer.pub, 'buyer', parse(request)[0][0])[9];
  }
  return { fake, submit, download, decide, client, workerPub: worker.pub };
}

const trace = mid => [['ticket', mid, attachmentId, objectUri(mid)], ['GET', mid, objectUri(mid)]];

for (const [mid, verdict] of [['msg-a', 'accepted'], ['msg-b', 'rejected']]) {
  test(`valid SDK transport, buyer ${verdict}`, async t => {
    const f = await setup(t);
    const request = await f.download(mid);
    assert.deepEqual(f.fake.calls, trace(mid));
    assert.equal(parse(request)[1], encode(payloads.get(mid)));
    assert.equal(f.decide(mid, request), verdict);
  });
}

test('shared attachment ID, distinct message contexts and substitution defense', async t => {
  const f = await setup(t);
  await assert.rejects(f.download('msg-a', f.submit('msg-b')), /signed context mismatch/);
  assert.deepEqual(f.fake.calls, []);
  const a = await f.download('msg-a');
  const b = await f.download('msg-b');
  assert.notEqual(parse(a)[1], parse(b)[1]);
  assert.deepEqual(f.fake.calls, [...trace('msg-a'), ...trace('msg-b')]);
  await assert.rejects(f.download('msg-a', f.submit('msg-a', payloads.get('msg-b'))), /SDK digest mismatch/);
});

test('corrupt object rejected after ticket and GET', async t => {
  const f = await setup(t);
  f.fake.corrupt = true;
  await assert.rejects(f.download('msg-a'));
  assert.deepEqual(f.fake.calls, trace('msg-a'));
});

test('adapter independently rejects altered bytes with unchanged SDK metadata', async t => {
  const f = await setup(t);
  const altered = {
    async downloadAttachment(ctx) {
      const result = await f.client.downloadAttachment(ctx);
      return { ...result, bytes: Buffer.from('xxxxx') };
    }
  };
  await assert.rejects(
    downloadEvidence(altered, context('msg-a'), f.submit('msg-a'), f.workerPub),
    /download integrity mismatch/
  );
  assert.deepEqual(f.fake.calls, trace('msg-a'));
});

test('buyer independently refuses bytes altered after adapter verification', async t => {
  const f = await setup(t);
  const request = await f.download('msg-a');
  const [envelope] = parse(request);
  const tampered = wire([envelope, encode(Buffer.from('xxxxx'))]);
  let verdict;
  try {
    verdict = f.decide('msg-a', tampered);
  } catch (error) {
    assert.match(String(error.message), /digest|integrity|hash|bytes|payload/i);
    return;
  }
  assert.equal(verdict, 'rejected');
});

test('invalid worker signature rejected before transport', async t => {
  const f = await setup(t);
  const envelope = parse(f.submit('msg-a'));
  envelope[0][2] = 'other-task';
  await assert.rejects(f.download('msg-a', wire(envelope)), /invalid signature/);
  assert.deepEqual(f.fake.calls, []);
});
