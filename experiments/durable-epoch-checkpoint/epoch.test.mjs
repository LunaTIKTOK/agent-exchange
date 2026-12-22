import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPrivateKey } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fork } from 'node:child_process';
import { committee, publicHex, sha256, model } from './epoch.mjs';

const hash = x => sha256(Buffer.from(x));
const flip = s => (s[0] === '0' ? '1' : '0') + s.slice(1);
const key = () => generateKeyPairSync('ed25519').privateKey;
const temp = () => mkdtempSync(join(tmpdir(), 'epoch-research-'));

function fixture() {
  const owner = key();
  const keys = Array.from({ length: 4 }, key);
  const pins = { deployment: 'lab', workId: 'work1', owner: publicHex(owner),
    seed: hash('synthetic salted commitment'), genesis: hash('synthetic genesis'),
    voters: keys.map((k,i) => ({ id: `v${i}`, key: publicHex(k) })) };
  const c = committee(pins);
  const dir = temp();
  const path = i => join(dir, `v${i}.sqlite`);
  const open = (i, mode = 'init') => c.replica(path(i), `v${i}`, keys[i], mode);
  const proposal = (value, tip = c.genesis) => c.authorize(owner, tip, hash(value), hash('evidence-' + value));
  return { owner, keys, pins, c, path, open, proposal };
}

function certify(replicas, authorization, chain, tip) {
  return { authorization, votes: replicas.map(r => r.vote(authorization, chain, tip)) };
}

function worker() {
  // Absolute executable and module paths. Do not inherit NODE_OPTIONS,
  // credentials, application configuration or test-runner environment.
  const env = {};
  if (process.platform === 'win32' && process.env.SystemRoot) {
    env.SystemRoot = process.env.SystemRoot;
  }
  return fork(fileURLToPath(import.meta.url), ['--race-worker'], {
    execPath: process.execPath, execArgv: [], env,
    stdio: ['ignore','ignore','ignore','ipc']
  });
}

if (process.argv[2] === '--race-worker') {
  // Each worker receives only one synthetic validator key over private IPC.
  let replica, input;
  process.on('message', msg => {
    try {
      if (msg.kind === 'setup') {
        input = msg;
        const privateKey = createPrivateKey({ type: 'pkcs8', format: 'der', key: Buffer.from(msg.der, 'base64') });
        replica = committee(msg.pins).replica(msg.path, 'v0', privateKey, 'reopen');
        process.send({ kind: 'ready' });
      } else if (msg.kind === 'go') {
        const vote = replica.vote(input.authorization, input.chain ?? [], input.tip,
          input.exitAfterCommit === true ? () => process.exit(73) : undefined);
        replica.close();
        process.send({ kind: 'signed', vote }, () => process.disconnect());
      } else throw new Error('unexpected IPC');
    } catch (err) {
      replica?.close();
      process.send({ kind: err.message === 'conflicting durable vote' ? 'conflict' : 'failure' }, () => process.disconnect());
    }
  });
} else {
  test('exhaustive one-epoch model and counterexamples', () => {
    const results = [model(), model(2), model(3, true)];
    for (const r of results) console.log(JSON.stringify(r));
    assert.deepEqual(results.map(r => [r.assignments, r.conflicts]), [[108,0],[108,18],[144,2]]);
    assert.equal(results[0].witness, null);
    for (const r of results.slice(1)) {
      assert.ok(r.witness.A.length >= r.q && r.witness.B.length >= r.q);
      assert.ok(r.witness.votes.includes('both'));
    }
  });

  test('pinned membership and signer separation', () => {
    const { pins, c, owner, keys, path, open } = fixture();
    for (const change of [p => p.voters.pop(), p => p.voters.push(p.voters[0]),
      p => { p.voters[1].id = p.voters[0].id; },
      p => { p.voters[1].key = p.voters[0].key; },
      p => { p.voters[1].key = p.owner; },
      p => { p.voters[1].key = '00'; }]) {
      const p = structuredClone(pins);
      change(p);
      assert.throws(() => committee(p));
    }
    assert.equal(committee({ ...pins, voters: [...pins.voters].reverse() }).config, c.config);
    assert.throws(() => c.replica(path(0), 'v0', owner, 'init'), /wrong signer/);
    assert.throws(() => open(0, 'reopen'), /ENOENT/);
    open(0).close();
    assert.throws(() => open(0), /EEXIST/);
    assert.throws(() => c.replica(path(0), 'v1', keys[1], 'reopen'), /identity/);
    const altered = committee({ ...pins, genesis: hash('other genesis') });
    assert.throws(() => altered.replica(path(0), 'v0', keys[0], 'reopen'), /identity/);
  });

  test('commit before release, interrupted retry, reopen and conflict', () => {
    const { c, open, proposal } = fixture();
    const a = proposal('A'), b = proposal('B');
    const first = open(0);
    assert.throws(() => first.vote(a, [], c.genesis, () => { throw new Error('interrupted'); }), /interrupted/);
    first.close();
    const second = open(0, 'reopen');
    try {
      assert.throws(() => second.vote(b, [], c.genesis), /conflicting/);
      const vote = second.vote(a, [], c.genesis);
      assert.deepEqual(second.vote(a, [], c.genesis), vote);
    } finally { second.close(); }
    const third = open(0, 'reopen');
    try { assert.throws(() => third.vote(b, [], c.genesis), /conflicting/); }
    finally { third.close(); }
  });

  test('owner authorization, certificates, replay, chain anchoring and bounds', () => {
    const { pins, owner, c, open, proposal } = fixture();
    const rs = [0,1,2].map(i => open(i));
    try {
      const a = proposal('A');
      const bad = { ...a, ownerSignature: flip(a.ownerSignature) };
      assert.throws(() => rs[0].vote(bad, [], c.genesis), /owner/);
      assert.throws(() => c.authorize(key(), c.genesis, hash('x'), hash('y')), /signer/);
      for (const field of ['ciphertext','evidence','previous','commitment']) {
        const copy = structuredClone(a);
        copy.proposal[field] = flip(copy.proposal[field]);
        assert.throws(() => rs[0].vote(copy, [], c.genesis));
      }
      const extra = structuredClone(a);
      extra.proposal.extra = true;
      assert.throws(() => rs[0].vote(extra, [], c.genesis), /shape/);
      const first = certify(rs, a, [], c.genesis);
      const tip = { epoch: 1, digest: c.verifyCertificate(first) };
      assert.deepEqual(c.history([first], tip), tip);
      for (const mutate of [x => { x.votes[1] = x.votes[0]; },
        x => { x.votes[0].id = 'outsider'; },
        x => { x.votes[0].signature = flip(x.votes[0].signature); },
        x => { x.authorization.ownerSignature = flip(x.authorization.ownerSignature); },
        x => { x.authorization = proposal('another'); },
        x => x.votes.pop(), x => x.votes.push(x.votes[0])]) {
        const copy = structuredClone(first);
        mutate(copy);
        assert.throws(() => c.verifyCertificate(copy));
      }
      for (const changes of [{ workId: 'work2' }, { deployment: 'lab2' },
        { seed: hash('other seed') }, { genesis: hash('other genesis') }, { owner: publicHex(key()) }]) {
        const foreign = committee({ ...pins, ...changes });
        assert.throws(() => foreign.verifyCertificate(first), /configuration/);
      }
      const b = proposal('B', tip);
      assert.throws(() => rs[0].vote(b, [], tip), /checkpoint/);
      assert.throws(() => rs[0].vote(b, [first], c.genesis), /checkpoint/);
      assert.throws(() => rs[0].vote(b, [], c.genesis), /skipped/);
      const skipped = proposal('skip', { ...tip, epoch: 2 });
      assert.throws(() => rs[0].vote(skipped, [first], tip), /skipped/);
      const wrong = proposal('wrong', { ...tip, digest: hash('fork') });
      assert.throws(() => rs[0].vote(wrong, [first], tip), /predecessor/);
      const broken = structuredClone(first);
      broken.votes[0].signature = flip(broken.votes[0].signature);
      assert.throws(() => rs[0].vote(b, [broken], tip), /vote/);
      const second = certify(rs, b, [first], tip);
      const end = { epoch: 2, digest: c.verifyCertificate(second) };
      assert.deepEqual(c.history([first, second], end), end);
      assert.throws(() => c.history([second], end), /skipped/);
      assert.throws(() => c.history([first], end), /checkpoint/);
      assert.throws(() => c.authorize(owner, { epoch: Number.MAX_SAFE_INTEGER, digest: tip.digest }, hash('x'), hash('y')), /epoch/);
    } finally { rs.forEach(r => r.close()); }
  });

  test('observation persists ancestry without prior votes and rejects rollback and forks', () => {
    const { c, keys, open, proposal } = fixture();
    const rs = [0,1,2].map(i => open(i));
    let observer;
    try {
      const first = certify(rs, proposal('A'), [], c.genesis);
      const one = { epoch: 1, digest: c.verifyCertificate(first) };
      const second = certify(rs, proposal('B', one), [first], one);
      const two = { epoch: 2, digest: c.verifyCertificate(second) };
      const chain = [first, second];
      observer = open(3);
      const bad = structuredClone(chain);
      bad[1].votes[0].signature = flip(bad[1].votes[0].signature);
      assert.throws(() => observer.observe(bad, two), /vote/);
      assert.throws(() => observer.observe(chain, { ...two, digest: flip(two.digest) }), /checkpoint/);
      assert.deepEqual(observer.observe(chain, two), two);
      assert.deepEqual(observer.observe(chain, two), two);
      assert.throws(() => observer.vote(proposal('old'), [], c.genesis), /high-water/);
      assert.throws(() => observer.vote(second.authorization, [first], one), /high-water/);
      assert.throws(() => observer.observe([first], one), /high-water/);
      observer.close();
      observer = open(3, 'reopen');
      assert.throws(() => observer.vote(second.authorization, [first], one), /high-water/);
      assert.throws(() => observer.observe([], c.genesis), /high-water/);

      // Deliberately violate storage uniqueness with synthetic keys to build
      // an independently verifiable fork outside the honest-storage model.
      const dir = temp();
      const forked = [0,1,2].map(i => c.replica(join(dir, `fork${i}.sqlite`), `v${i}`, keys[i], 'init'));
      try {
        const alt = certify(forked, proposal('fork-B', one), [first], one);
        const altTwo = { epoch: 2, digest: c.verifyCertificate(alt) };
        const altChain = [first, alt];
        assert.deepEqual(c.history(altChain, altTwo), altTwo);
        assert.throws(() => observer.observe(altChain, altTwo), /high-water/);
        assert.throws(() => observer.vote(proposal('fork-C', altTwo), altChain, altTwo), /high-water/);
        const third = certify(forked, proposal('fork-C', altTwo), altChain, altTwo);
        const altThree = { epoch: 3, digest: c.verifyCertificate(third) };
        assert.throws(() => observer.observe([...altChain, third], altThree), /high-water/);
      } finally { forked.forEach(r => r.close()); }
      assert.deepEqual(observer.observe(chain, two), two);
      const successor = proposal('C', two);
      assert.throws(() => observer.vote(successor, chain, one), /checkpoint/);
      assert.equal(observer.vote(successor, chain, two).id, 'v3');
    } finally { observer?.close(); rs.forEach(r => r.close()); }
  });

  test('fresh replica lacks network freshness and failed votes roll back advancement', () => {
    const { c, open, proposal } = fixture();
    const rs = [0,1,2].map(i => open(i));
    const fresh = open(3);
    try {
      const first = certify(rs, proposal('A'), [], c.genesis);
      const one = { epoch: 1, digest: c.verifyCertificate(first) };
      const second = certify(rs, proposal('B', one), [first], one);
      const two = { epoch: 2, digest: c.verifyCertificate(second) };
      const chain = [first, second];
      assert.throws(() => fresh.vote(proposal('bad successor', one), chain, two), /skipped/);
      // Epoch two exists elsewhere. The failed transaction did not observe it.
      assert.equal(fresh.vote(second.authorization, [first], one).id, 'v3');
      assert.throws(() => fresh.observe([], c.genesis), /high-water/);
      assert.deepEqual(fresh.observe(chain, two), two);
      assert.throws(() => fresh.vote(second.authorization, [first], one), /high-water/);
    } finally { fresh.close(); rs.forEach(r => r.close()); }
  });

  test('child exits after commit before signing and both records survive', { timeout: 30000 }, async () => {
    const { pins, keys, c, path, open, proposal } = fixture();
    open(0).close();
    const rs = [1,2,3].map(i => open(i));
    let first;
    try { first = certify(rs, proposal('A'), [], c.genesis); }
    finally { rs.forEach(r => r.close()); }
    const tip = { epoch: 1, digest: c.verifyCertificate(first) };
    const a = proposal('B', tip), b = proposal('conflict', tip);
    const der = keys[0].export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const child = worker();
    const messages = [];
    let timer;
    try {
      const status = await new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error('exit worker timeout')), 20000);
        child.once('error', reject);
        child.once('close', (code, signal) => resolve({ code, signal }));
        child.on('message', msg => {
          messages.push(msg);
          if (msg.kind === 'ready') child.send({ kind: 'go' });
        });
        child.send({ kind: 'setup', pins, der, path: path(0), authorization: a,
          chain: [first], tip, exitAfterCommit: true });
      });
      assert.deepEqual(status, { code: 73, signal: null });
      assert.deepEqual(messages, [{ kind: 'ready' }]);
    } finally {
      clearTimeout(timer);
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
    const r = open(0, 'reopen');
    try {
      assert.throws(() => r.vote(first.authorization, [], c.genesis), /high-water/);
      assert.throws(() => r.vote(b, [first], tip), /conflicting/);
      const retry = r.vote(a, [first], tip);
      assert.equal(retry.id, 'v0');
      assert.deepEqual(r.vote(a, [first], tip), retry);
      const others = [1,2].map(i => open(i, 'reopen'));
      try {
        const votes = [retry, ...others.map(x => x.vote(a, [first], tip))];
        assert.equal(c.verifyCertificate({ authorization: a, votes }), c.digest(a.proposal));
      } finally { others.forEach(x => x.close()); }
    } finally { r.close(); }
  });

  test('two versus two split can permanently prevent certification', () => {
    const { c, open, proposal } = fixture();
    const rs = [0,1,2,3].map(i => open(i));
    try {
      const a = proposal('A'), b = proposal('B');
      const left = certify(rs.slice(0,2), a, [], c.genesis);
      const right = certify(rs.slice(2), b, [], c.genesis);
      for (const cert of [left,right]) assert.throws(() => c.verifyCertificate(cert), /three/);
      rs.forEach((r,i) => assert.throws(() => r.vote(i < 2 ? b : a, [], c.genesis), /conflicting/));
    } finally { rs.forEach(r => r.close()); }
  });

  test('two processes contend for one durable validator lock', { timeout: 30000 }, async () => {
    const { pins, keys, c, path, open, proposal } = fixture();
    open(0).close();
    const values = [proposal('race-A'), proposal('race-B')];
    const children = [];
    const der = keys[0].export({ type: 'pkcs8', format: 'der' }).toString('base64');
    try {
      const outcomes = await new Promise((resolve, reject) => {
        let ready = 0, done = 0;
        const results = [];
        const timer = setTimeout(() => reject(new Error('race timeout')), 20000);
        timer.unref();
        values.forEach((authorization,i) => {
          const child = worker();
          children.push(child);
          child.on('error', reject);
          child.on('exit', code => {
            if (code !== 0 || !results[i]) reject(new Error('worker exited unexpectedly'));
          });
          child.on('message', msg => {
            if (msg.kind === 'ready') {
              if (++ready === 2) children.forEach(w => w.send({ kind: 'go' }));
            } else if (msg.kind === 'signed' || msg.kind === 'conflict') {
              results[i] = msg;
              if (++done === 2) { clearTimeout(timer); resolve(results); }
            } else reject(new Error('worker failed'));
          });
          child.send({ kind: 'setup', pins, der, path: path(0), authorization, tip: c.genesis });
        });
      });
      assert.deepEqual(outcomes.map(x => x.kind).sort(), ['conflict','signed']);
      const winner = outcomes.findIndex(x => x.kind === 'signed');
      const r = open(0, 'reopen');
      try {
        assert.deepEqual(r.vote(values[winner], [], c.genesis), outcomes[winner].vote);
        assert.throws(() => r.vote(values[1-winner], [], c.genesis), /conflicting/);
      } finally { r.close(); }
    } finally {
      for (const child of children) if (child.connected) child.disconnect();
    }
  });
}
