import { authenticated, check, decode, encode, execution, hash, id, parse, wire } from '../anp-work-evidence-pilot/profile.mjs';

export async function downloadEvidence(client, { messageId, attachmentId }, envelopeBytes, workerPem) {
  id(messageId);
  id(attachmentId);
  const envelope = parse(envelopeBytes);
  const s = authenticated(envelope, workerPem, execution);
  const m = s[9];
  check(s[8] === messageId && m.attachment_id === attachmentId, 'signed context mismatch');
  check(m.access_info.object_uri === `https://fixtures.invalid/${attachmentId}`, 'fixture URI mismatch');
  const { attachment: a, bytes } = await client.downloadAttachment({ messageId, attachmentId });
  check(bytes instanceof Uint8Array, 'invalid download');
  const data = Buffer.from(bytes);
  const digest = m.digest.value_b64u;
  check(a.id === attachmentId && a.mimeType === m.mime_type && a.size === Number(m.size), 'SDK metadata mismatch');
  check(a.sha256 === decode(digest, 32).toString('hex'), 'SDK digest mismatch');
  check(String(data.length) === m.size && hash(data) === digest, 'download integrity mismatch');
  return wire([envelope, encode(data)]);
}
