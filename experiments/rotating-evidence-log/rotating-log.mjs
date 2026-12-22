// SPDX-License-Identifier: MIT
// experiments/rotating-evidence-log/rotating-log.mjs
import { createHash } from 'node:crypto';
import { Voter, genesisHead, inspect, extend, proveNew } from '../roster-transition/roster.mjs';
import { evidenceHash, createHashTree } from '../exact-evidence-log/evidence-log.mjs';

const j = JSON.stringify;
const MiB = 1024 * 1024;
const MAX_BUNDLE = 8 * MiB;
const MAX_ANCHORS = 16;
const MAX_ENROLLED = 64;
const MAX_HISTORY = 256;
const PREFIX = 'PetitLapin/rotating-evidence-log/v1/';

function check(ok, reason = 'invalid rotating log input') {
  if (!ok) throw new Error(reason);
}

function wire(text, limit) {
  check(typeof text === 'string' && text.length <= limit && text.isWellFormed() && Buffer.byteLength(text) <= limit, 'wire bound');
  const value = JSON.parse(text);
  check(j(value) === text, 'noncanonical JSON');
  return value;
}

function tuple(value, length) {
  check(Array.isArray(value) && value.length === length, 'invalid tuple');
}

function ids(value, min, max) {
  check(Array.isArray(value) && value.length >= min && value.length <= max, 'ID count');
  for (let i = 0; i < value.length; i++) {
    const id = value[i];
    check(typeof id === 'string' && id.length === 64 && /^[0-9a-f]+$/.test(id), 'invalid ID');
    check(i === 0 || value[i - 1] < id, 'IDs must be sorted and unique');
  }
}

function hash(domain, value) {
  return createHash('sha256').update(PREFIX + domain + '\0' + j(value), 'utf8').digest('hex');
}

// The policy is provisioned independently, never extracted from a history.
// [initialFour, allEnrolledSorted, exactAnchorTextsByAppendPosition]
export function createRotatingLog(trustedPolicy) {
  check(arguments.length === 1);
  const policy = wire(trustedPolicy, MAX_BUNDLE);
  tuple(policy, 3);
  const [initial, enrolled, anchors] = policy;
  ids(initial, 4, 4);
  ids(enrolled, 4, MAX_ENROLLED);
  check(initial.every(id => enrolled.includes(id)), 'unenrolled initial voter');
  check(Array.isArray(anchors) && anchors.length > 0 && anchors.length <= MAX_ANCHORS, 'anchor schedule bound');
  for (const anchor of anchors) wire(anchor, MiB);
  const policyHash = hash('policy', policy);
  const commitment = ({ size, root }) => hash('commitment', [policyHash, size, root]);
  const empty = createHashTree().head();
  const genesis = j([commitment(empty), initial]);
  const startHead = genesisHead(genesis, enrolled);

  function admit(tree, bundle) {
    const index = tree.head().size;
    check(index < anchors.length, 'anchor schedule exhausted');
    // evidenceHash checks the exact document bounds, canonical audit encoding,
    // work certificate and proofs against the independently provisioned anchor.
    tree.append(evidenceHash(bundle, anchors[index]));
  }

  function replay(history, evidence, expectedHead) {
    // The existing roster verifier checks every transition, every signature,
    // both rotation quorums, enrollment and the external checkpoint.
    const state = inspect(genesis, history, expectedHead, enrolled);
    const entries = wire(history, MiB);
    const bundles = wire(evidence, MAX_BUNDLE);
    check(Array.isArray(bundles) && bundles.length === state.height && bundles.length <= anchors.length, 'evidence count');
    const tree = createHashTree();
    for (const [p] of entries) {
      if (p[0] === 'append') admit(tree, bundles[tree.head().size]);
      const head = tree.head();
      check(p[3] === head.size && p[4] === commitment(head), 'historical evidence commitment');
    }
    const head = tree.head();
    check(state.height === head.size && state.digest === commitment(head), 'final evidence commitment');
    return { state, tree, bundles, count: entries.length };
  }

  function summary(state, tree) {
    return Object.freeze({ ...state, keys: Object.freeze([...state.keys]), ...tree.head() });
  }

  function verify(history, evidence, expectedHead) {
    check(arguments.length === 3);
    const { state, tree } = replay(history, evidence, expectedHead);
    return summary(state, tree);
  }

  // Request wire is exactly ['append', canonicalBundleText] or
  // ['rotate', sortedNewFour]. No caller-supplied digest or anchor.
  function prepare(history, evidence, expectedHead, request) {
    const { state, tree, bundles, count } = replay(history, evidence, expectedHead);
    check(count < MAX_HISTORY, 'history full');
    const operation = wire(request, MAX_BUNDLE);
    tuple(operation, 2);
    const [kind, value] = operation;
    let proposal;
    let output = evidence;
    if (kind === 'append') {
      admit(tree, value);
      bundles.push(value);
      output = j(bundles);
      check(Buffer.byteLength(output) <= MAX_BUNDLE, 'evidence bundle full');
      const head = tree.head();
      proposal = ['append', state.head, state.generation, head.size, commitment(head), state.keys];
    } else {
      check(kind === 'rotate', 'unknown operation');
      ids(value, 4, 4);
      check(value.every(id => enrolled.includes(id)), 'unenrolled voter');
      check(value.every(id => !state.keys.includes(id)), 'overlapping rosters');
      proposal = ['rotate', state.head, state.generation + 1, state.height, state.digest, value];
    }
    return { proposal: j(proposal), evidence: output, tree };
  }

  function propose(history, evidence, expectedHead, request) {
    check(arguments.length === 4);
    return prepare(history, evidence, expectedHead, request).proposal;
  }

  function advance(history, evidence, expectedHead, request, certificate) {
    check(arguments.length === 5);
    const candidate = prepare(history, evidence, expectedHead, request);
    const entry = wire(certificate, 4096);
    tuple(entry, 3);
    check(j(entry[0]) === candidate.proposal, 'certificate proposal mismatch');
    const next = extend(genesis, history, expectedHead, certificate, enrolled);
    return Object.freeze({ history: next.history, evidence: candidate.evidence, state: summary(next.state, candidate.tree) });
  }

  // Only the trusted parent supplies a private KeyObject and its durable path.
  // Neither the key nor a general-purpose signing capability is returned.
  function openSigner(filename, privateKey) {
    check(arguments.length === 2);
    const voter = new Voter(filename, privateKey, genesis, enrolled);
    let closed = false;
    function old(history, evidence, expectedHead, request) {
      check(!closed && arguments.length === 4, 'closed or invalid signer call');
      const { proposal } = prepare(history, evidence, expectedHead, request);
      return voter.signOld(genesis, history, expectedHead, proposal);
    }
    function fresh(history, evidence, expectedHead, request) {
      check(!closed && arguments.length === 4, 'closed or invalid signer call');
      const { proposal } = prepare(history, evidence, expectedHead, request);
      check(JSON.parse(proposal)[0] === 'rotate', 'new proof requires rotation');
      return proveNew(privateKey, genesis, history, expectedHead, proposal, enrolled);
    }
    function close() {
      if (!closed) {
        closed = true;
        voter.close();
      }
    }
    return Object.freeze({ old, fresh, close });
  }

  return Object.freeze({ startHead, verify, propose, advance, openSigner });
}
