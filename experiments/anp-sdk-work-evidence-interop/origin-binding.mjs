// SPDX-License-Identifier: MIT
import { verifyRfc9421OriginProof, validateDidDocumentBinding } from '@awiki/anp-typescript-sdk';
import { authenticated, check, decode, execution, hash, id, integer, parse, wire } from '../anp-work-evidence-pilot/profile.mjs';

const METHOD = 'direct.send';
const CONTENT = 'application/anp-attachment-manifest+json';

function fields(x, names) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x), 'expected object');
  check(Object.keys(x).length === names.length && names.every(k => Object.hasOwn(x, k)), 'unexpected fields');
}

function https(uri) {
  check(typeof uri === 'string' && /^https:\/\//.test(uri), 'HTTPS required');
  const u = URL.parse(uri);
  check(u && u.href === uri && !u.username && !u.password && !uri.includes('#') && u.hostname !== 'fixtures.invalid', 'invalid object URI');
  return uri;
}

function descriptor(d, expectedId, uri, mime, bytes) {
  fields(d, ['attachment_id', 'mime_type', 'size', 'digest', 'access_info', 'encryption_info', ...(Object.hasOwn(d, 'filename') ? ['filename'] : [])]);
  check(id(d.attachment_id) === id(expectedId) && d.mime_type === mime, 'attachment role mismatch');
  if (Object.hasOwn(d, 'filename')) check(typeof d.filename === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(d.filename), 'invalid filename');
  fields(d.digest, ['alg', 'value_b64u']);
  fields(d.access_info, ['object_uri']);
  fields(d.encryption_info, ['mode']);
  check(d.encryption_info.mode === 'none' && d.digest.alg === 'sha-256', 'unsupported attachment');
  decode(d.digest.value_b64u, 32);
  check(d.access_info.object_uri === https(uri), 'object URI mismatch');
  check(d.size === String(bytes.length) && d.digest.value_b64u === hash(bytes), 'attachment bytes mismatch');
}

// The caller supplies independent whole Unix seconds and trusted policy.
export async function verifyOriginBinding(packetBytes, artifactBytes, envelopeBytes, policy, now) {
  integer(now);
  check(Buffer.isBuffer(artifactBytes) && Buffer.isBuffer(envelopeBytes), 'expected byte buffers');
  const artifact = Buffer.from(artifactBytes);
  const envelope = Buffer.from(envelopeBytes);
  const packet = parse(packetBytes);
  fields(packet, ['method', 'meta', 'body', 'origin_proof']);
  const { method, meta, body, origin_proof: proof } = packet;
  check(method === METHOD && proof && typeof proof === 'object' && !Array.isArray(proof), 'missing origin proof');
  const { senderDid, recipientDid, messageId, operationId, artifactId, envelopeId, artifactUri, envelopeUri, workerPem } = policy;
  const doc = structuredClone(policy.didDocument);
  const expected = execution(parse(wire(policy.expectedExecution)));
  check(typeof senderDid === 'string' && senderDid.startsWith('did:wba:') && doc.id === senderDid, 'sender document mismatch');
  check(typeof recipientDid === 'string' && /^did:[a-z0-9]+:[^\s#?]+$/.test(recipientDid), 'invalid recipient');
  check(artifactId !== envelopeId && artifactUri !== envelopeUri, 'roles must be distinct');
  fields(meta, ['profile', 'security_profile', 'sender_did', 'target', 'operation_id', 'message_id', 'created_at', 'content_type']);
  fields(meta.target, ['kind', 'did']);
  check(meta.profile === 'anp.direct.base.v1' && meta.security_profile === 'transport-protected' && meta.content_type === CONTENT, 'wrong direct profile');
  check(meta.sender_did === senderDid && meta.target.kind === 'agent' && meta.target.did === recipientDid, 'wrong endpoints');
  check(meta.operation_id === id(operationId) && meta.message_id === id(messageId), 'wrong message context');
  check(typeof meta.created_at === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(meta.created_at), 'invalid creation time');
  const createdAt = Date.parse(meta.created_at);
  check(Number.isFinite(createdAt) && new Date(createdAt).toISOString() === meta.created_at, 'invalid creation time');
  fields(body, ['payload']);
  fields(body.payload, ['attachments']);
  const a = body.payload.attachments;
  check(Array.isArray(a) && a.length === 2, 'expected two attachments');
  descriptor(a[0], artifactId, artifactUri, 'text/plain', artifact);
  descriptor(a[1], envelopeId, envelopeUri, 'application/json', envelope);
  const statement = authenticated(parse(envelope), workerPem, execution);
  check(wire(statement).equals(wire(expected)), 'unexpected execution');
  const local = statement[9];
  check(statement[5] === operationId && statement[8] === messageId && local.attachment_id === artifactId, 'execution correlation mismatch');
  check(local.size === String(artifact.length) && local.digest.value_b64u === hash(artifact), 'local manifest mismatch');
  check(await validateDidDocumentBinding(doc, true), 'invalid DID binding');
  let verified;
  try {
    verified = await verifyRfc9421OriginProof(proof, method, meta, body, {
      didDocument: doc, options: { expectedSignerDid: senderDid }
    });
  } catch (cause) {
    throw new Error('invalid origin proof', { cause });
  }
  const { parsedSignatureInput: input, verificationMethod: vm } = verified;
  const key = typeof vm === 'string' ? vm : vm.id;
  check(typeof key === 'string' && key.startsWith(senderDid + '#') && input.keyid === key, 'wrong verification method');
  check(Array.isArray(doc.authentication) && doc.authentication.some(v => (typeof v === 'string' ? v : v.id) === key), 'unauthorized authentication key');
  const created = integer(input.created);
  const expires = integer(input.expires);
  check(created < expires && expires - created <= 120, 'invalid proof lifetime');
  check(created <= now && now < expires, 'outside signed interval');
  const messageSecond = Math.floor(createdAt / 1000);
  check(created <= messageSecond && messageSecond < expires, 'created_at outside signed interval');
  check(messageSecond <= now, 'created_at after verification clock');
  check(typeof input.nonce === 'string' && input.nonce.trim().length > 0, 'missing signed nonce');
  return true;
}
