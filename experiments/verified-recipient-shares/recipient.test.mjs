// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { BlindingCommitment, GroupElement, SessionKeyShareProof } from '@nolai/libpep-wasm';
import { conformance, createPilot, receive, reconstruct, verifyActualShare, verifySource, verifyTransform } from './recipient.mjs';

{
  const fixture = createPilot();
  const sourceLocal = () => JSON.parse(fixture.sourcePrivateText);
  const packet = () => JSON.parse(fixture.packageText);
  const local = () => JSON.parse(fixture.privateText);
  const run = (p = packet(), l = local(), a = fixture.anchor) => receive(JSON.stringify(p), a, JSON.stringify(l));
  const rejectPacket = mutate => {
    const p = packet();
    mutate(p);
    assert.throws(() => run(p));
  };

  test('individual factor serializer conformance', () => {
    const result = conformance('0123456789abcdef'.repeat(4), packet().manifest.sourceContext);
    assert.equal(result.representation, packet().manifest.representation);
    assert.match(result.pointHex, /^[0-9a-f]{64}$/);
  });

  test('real ordered transform and final decrypt preserve exact signed envelope', () => {
    assert.equal(run(), fixture.original);
    assert.notEqual(packet().manifest.sourcePublic, packet().manifest.recipientPublic);
  });

  test('public package excludes private material and signed contents', () => {
    const secret = local();
    const envelope = JSON.parse(fixture.original);
    for (const value of [secret.blindedHex, envelope.signature, envelope.payload.salt, envelope.payload.data,
      ...secret.deliveries.map(item => item.recipient), ...sourceLocal().deliveries.map(item => item.source)]) {
      assert.equal(fixture.packageText.includes(value), false);
    }
  });

  test('proof-only succeeds while actual share from another context fails', () => {
    const p = packet();
    const role = p.manifest.roles[0];
    const proof = p.steps[0].recipientProof;
    const wrong = sourceLocal().deliveries[0].source;
    assert.equal(SessionKeyShareProof.fromJSON(proof).verify(
      BlindingCommitment.fromJSON(role.blinding), GroupElement.fromHex(role.recipient.pointHex)
    ), true);
    assert.throws(() => verifyActualShare(wrong, proof, role.blinding, role.recipient.pointHex));
    const l = local();
    l.deliveries[0].recipient = wrong;
    assert.throws(() => run(p, l), /actual share/);
  });

  test('valid proof with wrong actual share from other role', () => {
    const l = local();
    l.deliveries[0].recipient = l.deliveries[1].recipient;
    assert.throws(() => run(packet(), l), /actual share/);
  });

  test('source and recipient private fixtures are disjoint', () => {
    const s = sourceLocal();
    const r = local();
    for (let i = 0; i < 2; i++) {
      assert.deepEqual(Object.keys(s.deliveries[i]), ['role', 'source']);
      assert.deepEqual(Object.keys(r.deliveries[i]), ['role', 'recipient']);
      assert.equal(fixture.privateText.includes(s.deliveries[i].source), false);
      assert.equal(fixture.sourcePrivateText.includes(r.deliveries[i].recipient), false);
    }
    assert.throws(() => receive(fixture.packageText, fixture.anchor, fixture.sourcePrivateText), /unexpected fields/);
    r.deliveries[0].source = s.deliveries[0].source;
    assert.throws(() => run(packet(), r), /unexpected fields/);
  });

  test('source verifies its actual shares against the provisioned key', () => {
    const p = packet();
    const proofs = p.steps.map(step => step.sourceProof);
    assert.equal(verifySource(fixture.sourcePrivateText, fixture.anchor, proofs), p.manifest.sourcePublic);
    const s = sourceLocal();
    s.deliveries[1].source = local().deliveries[1].recipient;
    assert.throws(() => verifySource(JSON.stringify(s), fixture.anchor, proofs), /actual share/);
    const wrong = { ...p.manifest, sourcePublic: p.manifest.roles[0].recipient.pointHex };
    assert.throws(() => verifySource(fixture.sourcePrivateText, { ...fixture.anchor, manifest: JSON.stringify(wrong) }, proofs), /wrong source key/);
  });

  test('swapping source or recipient scalars without changing role labels fails', () => {
    const s = sourceLocal();
    const r = local();
    const [a, b] = s.deliveries;
    const [c, d] = r.deliveries;
    [a.source, b.source] = [b.source, a.source];
    [c.recipient, d.recipient] = [d.recipient, c.recipient];
    assert.throws(() => verifySource(JSON.stringify(s), fixture.anchor, packet().steps.map(step => step.sourceProof)), /actual share/);
    assert.throws(() => run(packet(), r), /actual share/);
  });

  test('public verification reconstructs without private shares', () => {
    const p = packet();
    const output = verifyTransform(fixture.packageText, fixture.anchor);
    assert.equal(typeof output, 'string');
    assert.notEqual(output, p.source);
    let expected = p.source;
    for (let i = 0; i < 2; i++) {
      expected = reconstruct(expected, p.steps[i].proof, p.manifest.roles[i], p.manifest.representation);
    }
    assert.equal(output, expected);
    assert.throws(() => receive(fixture.packageText, fixture.anchor, '{}'));
    assert.throws(() => verifyTransform(fixture.privateText, fixture.anchor));
  });

  test('shares and their valid proofs cannot replace a transform proof', () => {
    const p = packet();
    delete p.steps[0].proof;
    assert.throws(() => verifyTransform(JSON.stringify(p), fixture.anchor));
    assert.throws(() => run(p));
  });

  test('public source proof does not attest to a privately delivered scalar', () => {
    const s = sourceLocal();
    s.deliveries[0].source = local().deliveries[0].recipient;
    assert.doesNotThrow(() => verifyTransform(fixture.packageText, fixture.anchor));
    assert.throws(() => verifySource(JSON.stringify(s), fixture.anchor, packet().steps.map(step => step.sourceProof)), /actual share/);
  });

  test('fresh contexts and external anchors isolate work', () => {
    const other = createPilot();
    const a = packet().manifest;
    const b = JSON.parse(other.packageText).manifest;
    assert.notEqual(a.work, b.work);
    assert.equal(new Set([a.sourceContext, a.recipientContext, b.sourceContext, b.recipientContext]).size, 4);
    assert.throws(() => verifyTransform(fixture.packageText, other.anchor), /anchor mismatch/);
    assert.throws(() => receive(fixture.packageText, fixture.anchor, other.privateText), /actual share/);
  });

  test('identity is rejected even in an externally supplied manifest', () => {
    const p = packet();
    p.manifest.sourcePublic = '00'.repeat(32);
    const anchor = { ...fixture.anchor, manifest: JSON.stringify(p.manifest) };
    assert.throws(() => verifyTransform(JSON.stringify(p), anchor), /identity group point/);
    assert.throws(() => verifyActualShare(local().deliveries[0].recipient, p.steps[0].recipientProof, p.manifest.roles[0].blinding, '00'.repeat(32)), /identity group point/);
  });

  test('wrong private role labels are rejected', () => {
    const r = local();
    r.deliveries[0].role = 'beta';
    assert.throws(() => run(packet(), r), /role mismatch/);
  });

  test('altered source proof fails public verification', () => {
    const p = packet();
    p.steps[0].sourceProof = p.steps[0].recipientProof;
    assert.throws(() => verifyTransform(JSON.stringify(p), fixture.anchor));
  });

  test('altered share proof', () => rejectPacket(p => {
    const value = JSON.parse(p.steps[0].recipientProof);
    value.proof = (value.proof[0] === '0' ? '1' : '0') + value.proof.slice(1);
    p.steps[0].recipientProof = JSON.stringify(value);
  }));

  test('altered batch proof', () => rejectPacket(p => { p.steps[0].proof = '{}'; }));
  test('swapped pin', () => rejectPacket(p => { p.manifest.roles[0].recipient = p.manifest.roles[1].recipient; }));
  test('altered manifest', () => rejectPacket(p => { p.manifest.work = '00'.repeat(32); }));
  test('wrong role', () => rejectPacket(p => { p.steps[0].role = 'beta'; }));
  test('wrong context', () => rejectPacket(p => { p.steps[0].to = 'source'; }));
  test('wrong source cipher', () => rejectPacket(p => { p.source = p.source.split('|').reverse().join('|'); }));

  test('valid batch proof with wrong individual factors', () => {
    const p = packet();
    assert.throws(() => reconstruct(p.source, p.steps[0].proof, p.manifest.roles[1], p.manifest.representation));
  });

  test('unrelated point cannot accompany a valid factor pin', () => {
    const p = packet();
    const role = p.manifest.roles[0];
    role.source.pointHex = role.recipient.pointHex;
    assert.throws(() => reconstruct(p.source, p.steps[0].proof, role, p.manifest.representation), /factor point mismatch/);
  });

  test('swapped proof order with role labels unchanged', () => rejectPacket(p => {
    [p.steps[0].proof, p.steps[1].proof] = [p.steps[1].proof, p.steps[0].proof];
  }));

  test('wrong independently provisioned recipient key', () => {
    const p = packet();
    p.manifest.recipientPublic = p.manifest.roles[0].source.pointHex;
    const anchor = { ...fixture.anchor, manifest: JSON.stringify(p.manifest) };
    assert.throws(() => run(p, local(), anchor), /wrong recipient key/);
  });

  test('arbitrary malformed group encoding', () => {
    const p = packet();
    const role = p.manifest.roles[0];
    assert.throws(() => verifyActualShare(sourceLocal().deliveries[0].source, p.steps[0].sourceProof, role.blinding, 'ff'.repeat(32)));
  });

  test('duplicate JSON fields rejected', () => {
    assert.throws(() => receive('{"manifest":null,' + fixture.packageText.slice(1), fixture.anchor, fixture.privateText), /duplicate JSON/);
  });

  test('oversized input rejected before parsing', () => {
    assert.throws(() => receive('x'.repeat(2_000_001), fixture.anchor, fixture.privateText), /invalid string/);
  });
}

