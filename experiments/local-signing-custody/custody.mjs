// SPDX-License-Identifier: MIT
import { generateKeyPairSync } from 'node:crypto';
import { spawn } from 'node:child_process';
import { realpathSync, lstatSync, unlinkSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TextDecoder, isDeepStrictEqual } from 'node:util';
import { witnessPolicy } from '../durable-witnessed-exact-evidence/witness.mjs';
import { publicHex, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';
import { createEvidenceLog, evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';

const V = Object.freeze(['v0', 'v1', 'v2', 'v3']);
const ROLES = Object.freeze(['owner', ...V]);
const FILE = realpathSync.native(fileURLToPath(import.meta.url));
const WITNESS_FILE = fileURLToPath(new URL('../durable-witnessed-exact-evidence/witness.mjs', import.meta.url));
const WITNESS_DIR = dirname(WITNESS_FILE);
function stableDirectory() {
  check(normalize(realpathSync.native(WITNESS_FILE)) === normalize(WITNESS_FILE));
  check(normalize(realpathSync.native(WITNESS_DIR)) === normalize(WITNESS_DIR));
  const s = lstatSync(WITNESS_DIR, { bigint: true });
  check(s.isDirectory() && !s.isSymbolicLink() && s.ino !== 0n);
  return [s.dev, s.ino];
}
const MAX = 12 * 1024 * 1024;
const LIMIT = 40;
const TIMEOUT = 120000;
const hash = s => sha256(Buffer.from(s, 'utf8'));
const flip = s => (s[0] === '0' ? '1' : '0') + s.slice(1);
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function check(ok) {
  if (!ok) throw new Error('custody invariant failed');
}
function equal(a, b) { check(isDeepStrictEqual(a, b)); }
function shape(x, names) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x) &&
    Object.getPrototypeOf(x) === Object.prototype);
  const keys = names.split(' ');
  check(Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x, k)));
  return x;
}
function hex(x, n = 64) {
  check(typeof x === 'string' && x.length === n && /^[0-9a-f]+$/.test(x));
  return x;
}
function spki(x) {
  hex(x, 88);
  check(x.startsWith('302a300506032b6570032100'));
  return x;
}
function checkpoint(x) {
  shape(x, 'epoch digest root');
  check([0, 1, 2].includes(x.epoch));
  hex(x.digest); hex(x.root);
  return x;
}
function authorization(x) {
  shape(x, 'proposal ownerSignature');
  hex(x.ownerSignature, 128);
  const p = shape(x.proposal, 'config deployment workId epoch previous commitment ciphertext evidence');
  for (const k of ['config', 'previous', 'commitment', 'ciphertext', 'evidence']) hex(p[k]);
  check(p.deployment === 'astra-exact-witness-v1' && p.workId === 'exact-evidence-append-v1');
  check(p.epoch === 1 || p.epoch === 2);
  return x;
}
function vote(x, role) {
  shape(x, 'id signature');
  check(V.includes(role) && x.id === role);
  hex(x.signature, 128);
  return x;
}

// Compact JSON with unique fields, strict UTF-8 and no alternate number encodings.
// Evidence and proof strings are opaque here. The existing policy checks their bytes.
function encode(x) {
  let nodes = 0, remaining = MAX - 1;
  function charge(n) { remaining -= n; check(remaining >= 0); }
  function visit(v, depth) {
    check(depth <= 20 && ++nodes <= 4096);
    if (typeof v === 'string') {
      check(v.length <= 1048576 && v.isWellFormed() && Buffer.byteLength(v) <= 1048576);
      charge(Buffer.byteLength(JSON.stringify(v)));
    } else if (Array.isArray(v)) {
      check(Object.getPrototypeOf(v) === Array.prototype && v.length <= 32 && Reflect.ownKeys(v).length === v.length + 1);
      charge(2 + Math.max(0, v.length - 1));
      const out = [];
      for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, String(i));
        check(d?.enumerable && Object.hasOwn(d, 'value'));
        out.push(visit(d.value, depth + 1));
      }
      return out;
    } else if (v !== null && typeof v === 'object') {
      check(Object.getPrototypeOf(v) === Object.prototype);
      const keys = Object.keys(v).sort();
      check(keys.length <= 32 && Reflect.ownKeys(v).length === keys.length);
      charge(2 + Math.max(0, keys.length - 1));
      const out = Object.create(null);
      for (const k of keys) {
        check(k.length <= 48 && /^[A-Za-z][A-Za-z0-9]*$/.test(k));
        const d = Object.getOwnPropertyDescriptor(v, k);
        check(d.enumerable && Object.hasOwn(d, 'value'));
        charge(k.length + 3);
        out[k] = visit(d.value, depth + 1);
      }
      return out;
    } else {
      check(v === null || typeof v === 'boolean' ||
        (Number.isSafeInteger(v) && !Object.is(v, -0)));
      charge(JSON.stringify(v).length);
    }
    return v;
  }
  const s = JSON.stringify(visit(x, 0));
  check(Buffer.byteLength(s) < MAX);
  return s;
}
function line(x) { return encode(x) + '\n'; }
function parse(bytes) {
  check(bytes.length > 0 && bytes.length < MAX);
  const s = decoder.decode(bytes);
  check(!s.startsWith('\uFEFF'));
  const x = JSON.parse(s);
  check(encode(x) === s);
  return x;
}
function frames(stream, receive, fail, ended) {
  const buffer = Buffer.allocUnsafe(MAX);
  let size = 0, count = 0, stopped = false, complete = false;
  stream.on('close', () => { if (!complete) abort(); });
  function abort() {
    if (!stopped) { stopped = true; fail(); }
  }
  stream.on('error', abort);
  stream.on('data', chunk => {
    if (stopped) return;
    try {
      let start = 0;
      while (start < chunk.length) {
        const end = chunk.indexOf(10, start);
        const part = chunk.subarray(start, end < 0 ? chunk.length : end);
        check(size + part.length < MAX);
        part.copy(buffer, size);
        size += part.length;
        if (end < 0) break;
        check(++count <= LIMIT);
        const value = parse(buffer.subarray(0, size));
        size = 0;
        receive(value);
        if (stopped) return;
        start = end + 1;
      }
    } catch { abort(); }
  });
  stream.on('end', () => {
    if (stopped) return;
    if (size) return abort();
    complete = true;
    try { ended(); } catch { abort(); }
  });
}

const REASONS = new Map([
  ['conflicting durable vote', 'conflict'],
  ['history omits or conflicts with durable high-water checkpoint', 'stale'],
  ['untrusted anchor', 'anchor'],
  ['Evidence log rejected.', 'evidence'],
  ['invalid owner signature', 'owner-signature'],
  ['wrong pinned root', 'pin'],
  ['wrong authorized predecessor', 'predecessor'],
  ['wrong authorized root or leaf', 'binding'],
  ['wrong append position or size', 'position'],
  ['invalid vote', 'invalid-vote']
]);
const CODES = new Set([...REASONS.values(), 'initialized', 'identity', 'role', 'state']);
class Refusal extends Error {
  constructor(code) { super('request refused'); this.code = code; }
}
function requireState(ok, code) { if (!ok) throw new Refusal(code); }
function policyCall(fn) {
  try { return fn(); }
  catch (e) {
    if (e instanceof Error && Object.getPrototypeOf(e) === Error.prototype && REASONS.has(e.message)) {
      throw new Refusal(REASONS.get(e.message));
    }
    throw e;
  }
}

function documentText(x, max = 1048576) {
  check(typeof x === 'string' && x.length > 0 && x.isWellFormed() && Buffer.byteLength(x) <= max);
}
function appendInput(a) {
  shape(a, 'bundle anchorId index size root inclusion consistency');
  documentText(a.bundle); hex(a.anchorId); hex(a.root);
  documentText(a.inclusion, 1536); documentText(a.consistency, 1536);
  check(Number.isSafeInteger(a.index) && a.index >= 0 && Number.isSafeInteger(a.size) && a.size >= 0);
}
function certificateInput(c) {
  shape(c, 'authorization votes'); authorization(c.authorization);
  check(Array.isArray(c.votes) && c.votes.length === 3);
  for (const v of c.votes) vote(v, v.id);
}
function requestShape(q) {
  check(q !== null && typeof q === 'object' && Object.hasOwn(q, 'op'));
  switch (q.op) {
    case 'register': case 'stop': case 'reopen': return shape(q, 'op');
    case 'init': {
      shape(q, 'op pins');
      const p = shape(q.pins, 'owner voters anchors');
      spki(p.owner);
      check(Array.isArray(p.voters) && p.voters.length === 4);
      p.voters.forEach((v, i) => { shape(v, 'id key'); check(v.id === V[i]); spki(v.key); });
      check(new Set([p.owner, ...p.voters.map(v => v.key)]).size === 5);
      check(Array.isArray(p.anchors) && p.anchors.length === 2);
      p.anchors.forEach((row, i) => {
        check(Array.isArray(row) && row.length === 2 - i);
        row.forEach(s => documentText(s));
      });
      return;
    }
    case 'advance':
      shape(q, 'op append certificate'); appendInput(q.append); certificateInput(q.certificate); return;
    case 'vote':
      shape(q, 'op chain pin append authorization'); authorization(q.authorization); appendInput(q.append); break;
    case 'authorize': shape(q, 'op chain pin append'); appendInput(q.append); break;
    case 'observe': shape(q, 'op chain pin'); break;
    default: check(false);
  }
  checkpoint(q.pin);
  check(Array.isArray(q.chain) && q.chain.length <= 2);
  q.chain.forEach(certificateInput);
}

// The only signing key generation in this module occurs inside the child entry point.
function signer(role) {
  check(ROLES.includes(role));
  const { privateKey } = generateKeyPairSync('ed25519');
  const key = spki(publicHex(privateKey));
  let registered = false, policy, replica, stopped = false;
  let history = [], previous, store, directory;
  const owner = role === 'owner';
  function close() {
    const active = replica;
    replica = undefined;
    active?.close();
  }
  function handle(q) {
    check(!stopped);
    requestShape(q);
    if (q.op === 'register') {
      shape(q, 'op');
      requireState(!registered, 'state');
      registered = true;
      return { role, key };
    }
    requireState(registered, 'state');
    if (q.op === 'init') {
      shape(q, 'op pins');
      requireState(!policy, 'initialized');
      const p = witnessPolicy(q.pins);
      equal(q.pins.voters.map(v => v.id), V);
      const mine = owner ? q.pins.owner : q.pins.voters.find(v => v.id === role)?.key;
      requireState(mine === key, 'identity');
      const rows = q.pins.anchors;
      check(rows.length === 2 && rows[0].length === 2 && rows[1].length === 1);
      check(rows[0][0] !== rows[0][1] && rows[1][0] === rows[0][1]);
      if (!owner) {
        directory = stableDirectory();
        const path = database(key);
        check(absent(path) && noSidecars(path));
        replica = p.openWitness(role, privateKey, 'init');
        equal(stableDirectory(), directory);
        store = identity(path);
        check(store !== null && noSidecars(path));
      }
      policy = p;
      previous = p.genesis;
      return { config: p.config, genesis: previous };
    }
    requireState(!!policy, 'state');
    switch (q.op) {
      case 'authorize':
        shape(q, 'op chain pin append');
        requireState(owner, 'role');
        requireState(isDeepStrictEqual(q.chain, history) && isDeepStrictEqual(q.pin, previous), 'state');
        return authorization(policyCall(() => policy.authorize(privateKey, q.chain, q.pin, q.append)));
      case 'vote':
        shape(q, 'op chain pin append authorization');
        requireState(!owner, 'role');
        // Durable ancestry and the vote lock belong to the existing replica.
        return vote(policyCall(() => replica.vote(q.chain, q.pin, q.append, q.authorization)), role);
      case 'reopen':
        shape(q, 'op');
        requireState(!owner, 'role');
        close();
        equal(stableDirectory(), directory);
        equal(identity(database(key)), store);
        check(noSidecars(database(key)));
        replica = policy.openWitness(role, privateKey, 'reopen');
        equal(identity(database(key)), store);
        return { role, key };
      case 'observe': {
        shape(q, 'op chain pin');
        requireState(!owner, 'role');
        return checkpoint(policyCall(() => replica.observe(q.chain, q.pin)));
      }
      case 'advance': {
        shape(q, 'op append certificate');
        requireState(owner, 'role');
        const next = policyCall(() => policy.verifyAppend(history, previous, q.append, q.certificate));
        history = [...history, q.certificate];
        previous = next;
        return checkpoint(next);
      }
      case 'stop':
        shape(q, 'op');
        close(); stopped = true;
        return { stopped: true };
      default: throw new Refusal('role');
    }
  }
  return { handle, close, finished: () => stopped };
}

function child(role) {
  const actor = signer(role);
  let busy = false, failed = false, inputEnded = false, seq = 0;
  process.exitCode = 1;
  function finish() {
    if (!inputEnded || busy || failed) return;
    check(actor.finished());
    actor.close();
    process.stdout.end(() => { if (!failed) process.exitCode = 0; });
  }
  function fail() {
    if (failed) return;
    failed = true;
    try { actor.close(); } catch {}
    process.exit(1);
  }
  process.stdout.on('error', fail);
  process.once('uncaughtException', fail);
  process.once('unhandledRejection', fail);
  frames(process.stdin, request => {
    check(!busy && !actor.finished());
    shape(request, 'seq request');
    check(request.seq === ++seq);
    busy = true;
    let response;
    try {
      const result = actor.handle(request.request);
      response = { seq, result: validate(role, request.request.op, result) };
    }
    catch (e) {
      if (!(e instanceof Refusal) || !CODES.has(e.code)) throw e;
      response = { seq, rejected: e.code };
    }
    process.stdout.write(line(response), error => {
      if (error) return fail();
      busy = false;
      finish();
    });
  }, fail, () => {
    check(actor.finished());
    inputEnded = true;
    finish();
  });
}

class Failure extends Error {
  constructor(kind) { super('custody ' + kind); this.kind = kind; }
}
function validate(role, op, value) {
  switch (op) {
    case 'register': case 'reopen':
      check(op === 'register' || V.includes(role));
      shape(value, 'role key'); check(value.role === role); spki(value.key); break;
    case 'init':
      shape(value, 'config genesis'); hex(value.config); checkpoint(value.genesis);
      check(value.genesis.epoch === 0); break;
    case 'authorize': check(role === 'owner'); authorization(value); break;
    case 'vote': vote(value, role); break;
    case 'observe': check(V.includes(role)); checkpoint(value); break;
    case 'advance': check(role === 'owner'); checkpoint(value); check(value.epoch > 0); break;
    case 'stop': equal(value, { stopped: true }); break;
    default: check(false);
  }
  return value;
}
function launch(role) {
  check(ROLES.includes(role));
  const env = {};
  for (const k of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  const cp = spawn(process.execPath, [FILE, '--custodian', role], {
    shell: false, windowsHide: true, env, stdio: ['pipe', 'pipe', 'ignore']
  });
  let pending, failure, closing = false, closed = false, eof = false, sequence = 0;
  let stopAcknowledged = false, inputFinished = false, killed = false;
  cp.stdin.once('finish', () => { inputFinished = true; });
  function fail(kind = 'transport') {
    if (!failure) failure = new Failure(kind);
    if (pending) {
      const p = pending; pending = undefined;
      clearTimeout(p.timer); p.reject(failure);
    }
    if (!closed && !killed) {
      killed = true;
      cp.stdin.destroy();
      try { cp.kill('SIGKILL'); } catch {}
    }
  }
  const exited = new Promise(resolve => cp.once('close', (code, signal) => {
    closed = true;
    if (!closing || !stopAcknowledged || !inputFinished || pending || code !== 0 || signal !== null || !eof) fail();
    resolve();
  }));
  cp.on('error', () => fail());
  cp.stdin.on('error', () => fail());
  frames(cp.stdout, frame => {
    check(pending && !failure && !closing && frame.seq === pending.seq);
    const p = pending;
    let reply;
    if (Object.hasOwn(frame, 'rejected')) {
      shape(frame, 'seq rejected');
      check(p.expected !== undefined && CODES.has(frame.rejected) && frame.rejected === p.expected);
      reply = { rejected: frame.rejected };
    } else {
      shape(frame, 'seq result');
      check(p.expected === undefined);
      reply = { result: validate(role, p.op, frame.result) };
      if (p.op === 'stop') {
        stopAcknowledged = true;
        closing = true;
        cp.stdin.end();
      }
    }
    clearTimeout(p.timer); pending = undefined; p.resolve(reply);
  }, () => fail(), () => {
    eof = true;
    if (!closing || pending) fail();
  });
  function request(q, expected) {
    if (failure) throw failure;
    check(!pending && !closed && !closing && !eof && sequence < LIMIT);
    requestShape(q);
    const data = line({ seq: sequence + 1, request: q });
    sequence++;
    return new Promise((resolve, reject) => {
      pending = { seq: sequence, op: q.op, expected, resolve, reject,
        timer: setTimeout(() => fail('timeout'), TIMEOUT) };
      try { cp.stdin.write(data, error => { if (error) fail(); }); } catch { fail(); }
    });
  }
  async function ask(q) {
    const reply = await request(q);
    if (Object.hasOwn(reply, 'rejected')) throw new Failure('protocol');
    return reply.result;
  }
  async function refuse(q, expected) {
    check(CODES.has(expected));
    const reply = await request(q, expected);
    if (reply.rejected !== expected) throw new Failure('unexpected-response');
    return reply.rejected;
  }
  async function close(graceful) {
    let timer;
    try {
      timer = setTimeout(() => fail('timeout'), 5000);
      if (graceful && !failure && !closed) await ask({ op: 'stop' });
      if (!graceful || failure || pending || !stopAcknowledged) fail();
    } catch { fail(); }
    await exited;
    clearTimeout(timer);
    return closed && eof && inputFinished && stopAcknowledged && !failure;
  }
  return { ask, refuse, close, pid: cp.pid };
}

function database(key) {
  return join(WITNESS_DIR, `witness-${hash(spki(key))}.sqlite`);
}
function absent(path) {
  try { lstatSync(path); return false; }
  catch (e) { if (e.code === 'ENOENT') return true; throw e; }
}
function noSidecars(path) {
  return ['-wal', '-shm', '-journal'].every(s => absent(path + s));
}
function identity(path) {
  const s = lstatSync(path, { bigint: true });
  if (!s.isFile() || s.isSymbolicLink() || s.nlink !== 1n || s.ino === 0n) return null;
  return [s.dev, s.ino, s.birthtimeNs];
}
function cleanup(owned) {
  for (const [key, { original, directory }] of owned) {
    try {
      if (!original || !isDeepStrictEqual(stableDirectory(), directory)) continue;
      const path = database(key);
      if (!noSidecars(path) || !isDeepStrictEqual(identity(path), original)) continue;
      unlinkSync(path);
    } catch { /* Retain uncertain files. Never sweep directories or sidecars. */ }
  }
}
async function audit() {
  const { bundle, anchor } = await runAudit();
  return serializeAudit(bundle, anchor);
}
function append(log, a) {
  const { index, size, root } = log.append(a.bundle, a.anchor);
  return { bundle: a.bundle, anchorId: hash(a.anchor), index, size, root,
    inclusion: log.inclusion(index, size), consistency: log.consistency(index, size) };
}

export async function runCustody() {
  const workers = new Map(), owned = new Map();
  let success = false, result, failure;
  try {
    const A = await audit(), B = await audit();
    check(A.anchor !== B.anchor && evidenceHash(A.bundle, A.anchor) !== evidenceHash(B.bundle, B.anchor));
    const log = createEvidenceLog();
    const a = append(log, A), b = append(log, B), competing = append(createEvidenceLog(), B);
    for (const role of ROLES) workers.set(role, launch(role));
    const ask = (role, q) => workers.get(role).ask(q);
    const refuse = (role, q, reason) => workers.get(role).refuse(q, reason);
    const ids = {};
    for (const role of ROLES) ids[role] = await ask(role, { op: 'register' });
    check(new Set(ROLES.map(r => ids[r].key)).size === 5);
    const pids = ROLES.map(r => workers.get(r).pid);
    check(pids.every(n => Number.isSafeInteger(n) && n > 0 && n !== process.pid));
    check(new Set(pids).size === 5);
    const pins = { owner: ids.owner.key, voters: V.map(id => ({ id, key: ids[id].key })),
      anchors: [[A.anchor, B.anchor], [B.anchor]] };
    const verifier = witnessPolicy(structuredClone(pins));
    const zero = verifier.genesis;
    const checks = { identity: [], initialized: [], stale: [], reopened: [] };
    for (const role of ROLES) {
      const wrong = structuredClone(pins);
      const index = role === 'owner' ? 0 : V.indexOf(role);
      [wrong.owner, wrong.voters[index].key] = [wrong.voters[index].key, wrong.owner];
      checks.identity.push(await refuse(role, { op: 'init', pins: wrong }, 'identity'));
      let path, directory;
      if (role !== 'owner') {
        directory = stableDirectory();
        path = database(ids[role].key);
        check(absent(path) && noSidecars(path));
      }
      equal(await ask(role, { op: 'init', pins }), { config: verifier.config, genesis: zero });
      if (path) {
        equal(stableDirectory(), directory);
        const original = identity(path);
        check(original !== null && noSidecars(path));
        owned.set(ids[role].key, { original, directory });
      }
      const changed = structuredClone(pins);
      changed.anchors[0][0] = 'unauthorized-synthetic-anchor';
      checks.initialized.push(await refuse(role, { op: 'init', pins: changed }, 'initialized'));
    }
    const authorize = (chain, pin, append) => ask('owner', { op: 'authorize', chain, pin, append });
    const voteRequest = (chain, pin, append, auth) => ({ op: 'vote', chain, pin, append, authorization: auth });
    const fake = { ...a, anchorId: hash('unauthorized-synthetic-anchor') };
    checks.ownerAnchor = await refuse('owner', { op: 'authorize', chain: [], pin: zero, append: fake }, 'anchor');
    const authA = await authorize([], zero, a);
    const authOther = await authorize([], zero, competing);
    check(authA.proposal.previous === zero.digest && authOther.proposal.previous === zero.digest);
    check(authA.proposal.evidence === a.root && authOther.proposal.evidence === competing.root);
    check(authA.proposal.config === verifier.config && authOther.proposal.config === verifier.config);
    const firstRequest = voteRequest([], zero, a, authA);
    checks.anchor = await refuse('v0', { ...firstRequest, append: fake }, 'anchor');
    checks.substitution = await refuse('v0', { ...firstRequest,
      append: { ...a, anchorId: hash(B.anchor) } }, 'evidence');
    checks.proof = await refuse('v0', { ...firstRequest, append: { ...a, inclusion: '[ ]' } }, 'evidence');
    checks.pin = await refuse('v0', { ...firstRequest, pin: { ...zero, root: flip(zero.root) } }, 'pin');
    checks.signature = await refuse('v0', { ...firstRequest,
      authorization: { ...authA, ownerSignature: flip(authA.ownerSignature) } }, 'owner-signature');
    checks.role = await refuse('owner', firstRequest, 'role');
    checks.voterRole = await refuse('v1', { op: 'authorize', chain: [], pin: zero, append: a }, 'role');
    checks.ownerProof = await refuse('owner', { op: 'authorize', chain: [], pin: zero,
      append: { ...a, inclusion: '[ ]' } }, 'evidence');
    checks.position = await refuse('v1', { ...firstRequest, append: { ...a, index: 1 } }, 'position');
    checks.binding = await refuse('v2', { ...firstRequest, authorization: authOther }, 'binding');
    const firstVote = await ask('v0', firstRequest);
    async function reopen(role) {
      equal(await ask(role, { op: 'reopen' }), ids[role]);
      checks.reopened.push(role);
    }
    await reopen('v0');
    checks.conflict = await refuse('v0', voteRequest([], zero, competing, authOther), 'conflict');
    const retry = await ask('v0', firstRequest);
    equal(retry, firstVote);
    const first = { authorization: authA, votes: [firstVote,
      await ask('v1', firstRequest), await ask('v2', firstRequest)] };
    const invalidFirst = structuredClone(first);
    invalidFirst.votes[0].signature = flip(invalidFirst.votes[0].signature);
    checks.ownerCertificate = await refuse('owner', { op: 'advance', append: a, certificate: invalidFirst }, 'invalid-vote');
    const one = verifier.verifyAppend([], zero, a, first);
    const chain = [first];
    equal(verifier.verifyHistory(chain, one), one);
    equal(await ask('owner', { op: 'advance', append: a, certificate: first }), one);
    const observations = [];
    async function observeAll(history, pin) {
      const row = [];
      for (const role of V) {
        const observed = await ask(role, { op: 'observe', chain: history, pin });
        equal(observed, pin); row.push({ role, pin: observed });
      }
      observations.push(row);
    }
    await observeAll(chain, one);
    checks.ownerRollback = await refuse('owner', { op: 'authorize', chain: [], pin: zero, append: a }, 'state');
    checks.invalidHistory = await refuse('v3', { op: 'observe', chain: [invalidFirst], pin: one }, 'invalid-vote');
    const authB = await authorize(chain, one, b);
    const secondRequest = voteRequest(chain, one, b, authB);
    checks.consistency = await refuse('v3', { ...secondRequest,
      append: { ...b, consistency: '[]' } }, 'evidence');
    checks.predecessor = await refuse('v3', { ...secondRequest, authorization: authA }, 'predecessor');
    checks.positionAnchor = await refuse('v3', { ...secondRequest,
      append: { ...b, anchorId: hash(A.anchor) } }, 'anchor');
    const second = { authorization: authB, votes: [await ask('v0', secondRequest),
      await ask('v1', secondRequest), await ask('v3', secondRequest)] };
    const two = verifier.verifyAppend(chain, one, b, second);
    const full = [first, second];
    equal(verifier.verifyHistory(full, two), two);
    equal(await ask('owner', { op: 'advance', append: b, certificate: second }), two);
    await observeAll(full, two);
    for (const role of V) {
      await reopen(role);
      checks.stale.push(await refuse(role, { op: 'observe', chain, pin: one }, 'stale'));
      equal(await ask(role, { op: 'observe', chain: full, pin: two }), two);
    }
    checks.staleVote = await refuse('v2', secondRequest, 'stale');
    equal(await ask('v2', { op: 'observe', chain: full, pin: two }), two);
    result = { pins, config: verifier.config, appends: [a, b], certificates: full,
      checkpoints: [zero, one, two], competing, competingAuthorization: authOther,
      firstVote, retry, observations, checks, processCount: new Set(pids).size };
    success = true;
  } catch (e) {
    failure = e instanceof Failure ? e : new Failure('internal');
  } finally {
    const statuses = await Promise.allSettled([...workers.values()].map(w => w.close(success)));
    const clean = statuses.every(s => s.status === 'fulfilled' && s.value === true);
    if (success && !clean) failure = new Failure('transport');
    if (success && clean) cleanup(owned);
  }
  if (failure) throw failure;
  return result;
}

function mainFile(name) {
  try {
    const normalized = p => {
      const s = normalize(realpathSync.native(p));
      return process.platform === 'win32' ? s.toLowerCase() : s;
    };
    return normalized(name) === normalized(FILE);
  } catch { return false; }
}
if (process.argv[1] && mainFile(process.argv[1])) {
  try {
    const args = process.argv.slice(2);
    if (args.length === 2 && args[0] === '--custodian' && ROLES.includes(args[1])) {
      child(args[1]);
    } else {
      check(args.length === 0);
      const result = await runCustody();
      process.stdout.write(JSON.stringify({ config: result.config,
        checkpoints: result.checkpoints, checks: result.checks }) + '\n');
    }
  } catch (e) {
    if (process.argv.length === 2) {
      const kind = e instanceof Failure ? e.kind : 'internal';
      process.stderr.write('Custody failed (' + kind + ').\n');
    }
    process.exitCode = 1;
  }
}
