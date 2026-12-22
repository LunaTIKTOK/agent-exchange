// SPDX-License-Identifier: MIT
import { createHash } from 'node:crypto';
import { verifyAuditJSON } from '../portable-work-audit/relay.mjs';

const DOMAIN = Buffer.from('astra/exact-portable-evidence/v1\0', 'ascii');
const MAX_DOCUMENT = 1048576;
export const MAX_LEAVES = 1048576;
const MAX_PATH = 21;
const MAX_PROOF = 1536;
const HEX = /^[0-9a-f]{64}$/;

function check(ok) {
  if (!ok) throw new Error('Evidence log rejected.');
}

function digest(...parts) {
  const h = createHash('sha256');
  for (const part of parts) h.update(part);
  return h.digest('hex');
}

export const EMPTY_ROOT = digest();

function hashValue(value) {
  check(typeof value === 'string' && value.length === 64 && HEX.test(value));
  return value;
}

function sizeValue(value) {
  check(Number.isSafeInteger(value) && !Object.is(value, -0) && value >= 0 && value <= MAX_LEAVES);
  return value;
}

function position(index, size) {
  sizeValue(index);
  check(index < size);
}

function pin(size, root) {
  sizeValue(size);
  hashValue(root);
  if (size === 0) check(root === EMPTY_ROOT);
}

function node(left, right) {
  return digest(Buffer.of(1), Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

function document(text) {
  check(typeof text === 'string' && text.length > 0 && text.length <= MAX_DOCUMENT);
  check(text.isWellFormed() && Buffer.byteLength(text, 'utf8') <= MAX_DOCUMENT);
  // Keep document bytes out of Node's shared small-buffer allocation pool.
  const bytes = Buffer.alloc(Buffer.byteLength(text, 'utf8'));
  bytes.write(text, 'utf8');
  return bytes;
}

function length(bytes) {
  const field = Buffer.alloc(4);
  field.writeUInt32BE(bytes.length);
  return field;
}

// Immutable strings eliminate mutation between validation and hashing.
// The prior verifier enforces the canonical JSON and replays the actual proofs.
export function evidenceHash(bundleText, trustedAnchorText) {
  check(arguments.length === 2);
  let bundle, anchor;
  try {
    bundle = document(bundleText);
    anchor = document(trustedAnchorText);
    verifyAuditJSON(bundleText, trustedAnchorText);
    return digest(Buffer.of(0), DOMAIN, Buffer.of(1), length(bundle), bundle,
      Buffer.of(2), length(anchor), anchor);
  } catch {
    throw new Error('Evidence log rejected.');
  } finally {
    bundle?.fill(0);
    anchor?.fill(0);
  }
}

// Largest power of two strictly smaller than n, for n >= 2.
function split(n) {
  // All supported sizes fit in 21 bits. Subtracting one handles powers of two.
  return 2 ** (31 - Math.clz32(n - 1));
}

// The proof wire format is exclusively a canonical JSON array of hashes.
// Neither head, the index nor the previous size is taken from that array.
function readPath(text) {
  check(typeof text === 'string' && text.length >= 2 && text.length <= MAX_PROOF);
  let path;
  try { path = JSON.parse(text); } catch { check(false); }
  check(Array.isArray(path) && path.length <= MAX_PATH);
  for (const item of path) hashValue(item);
  check(JSON.stringify(path) === text);
  let cursor = 0;
  return {
    next() { check(cursor < path.length); return path[cursor++]; },
    finish() { check(cursor === path.length); }
  };
}

function encodePath(path) {
  check(path.length <= MAX_PATH);
  const text = JSON.stringify(path);
  check(text.length <= MAX_PROOF);
  return text;
}

// Low-level hash-only verification. It makes no evidence-validity assertion.
export function verifyHashInclusion(leafHash, index, expectedSize, expectedRoot, proofText) {
  check(arguments.length === 5);
  hashValue(leafHash);
  pin(expectedSize, expectedRoot);
  position(index, expectedSize);
  const path = readPath(proofText);
  function rebuild(i, n) {
    if (n === 1) return leafHash;
    const k = split(n);
    if (i < k) return node(rebuild(i, k), path.next());
    const right = rebuild(i - k, n - k);
    return node(path.next(), right);
  }
  const root = rebuild(index, expectedSize);
  path.finish();
  check(root === expectedRoot);
  return true;
}

export function verifyEvidenceInclusion(bundleText, trustedAnchorText, index, expectedSize, expectedRoot, proofText) {
  check(arguments.length === 6);
  pin(expectedSize, expectedRoot);
  position(index, expectedSize);
  // Check encoding and exact topology before expensive historical replay.
  const shape = readPath(proofText);
  let i = index, n = expectedSize;
  while (n > 1) {
    shape.next();
    const k = split(n);
    if (i < k) n = k;
    else { i -= k; n -= k; }
  }
  shape.finish();
  const leaf = evidenceHash(bundleText, trustedAnchorText);
  return verifyHashInclusion(leaf, index, expectedSize, expectedRoot, proofText);
}

// Reconstruct both roots from the unique decomposition selected by the sizes.
// A complete left prefix can reuse the independently pinned old root.
export function verifyConsistency(oldSize, oldRoot, newSize, newRoot, proofText) {
  check(arguments.length === 5);
  pin(oldSize, oldRoot);
  pin(newSize, newRoot);
  check(oldSize <= newSize);
  const path = readPath(proofText);
  if (oldSize === 0 || oldSize === newSize) {
    path.finish();
    if (oldSize === newSize) check(oldRoot === newRoot);
    return true;
  }
  function rebuild(m, n, reuse) {
    if (m === n) {
      const seed = reuse ? oldRoot : path.next();
      return [seed, seed];
    }
    const k = split(n);
    if (m <= k) {
      const [before, after] = rebuild(m, k, reuse);
      return [before, node(after, path.next())];
    }
    const [before, after] = rebuild(m - k, n - k, false);
    const left = path.next();
    return [node(left, before), node(left, after)];
  }
  const [before, after] = rebuild(oldSize, newSize, true);
  path.finish();
  check(before === oldRoot && after === newRoot);
  return true;
}

// Each level stores completed, aligned power-of-two subtrees only.
// Incomplete right edges are assembled from their completed blocks on demand.
export function createHashTree() {
  check(arguments.length === 0);
  const levels = [[]];
  const seen = new Set();
  let count = 0;

  function range(start, n) {
    if (n === 0) return EMPTY_ROOT;
    const level = Math.floor(Math.log2(n));
    const width = 2 ** level;
    check(start % width === 0);
    const left = levels[level][start / width];
    if (width === n) return left;
    return node(left, range(start + width, n - width));
  }

  function head(size = count) {
    check(arguments.length <= 1 && (arguments.length === 0 || arguments[0] !== undefined));
    sizeValue(size);
    check(size <= count);
    return Object.freeze({ size, root: range(0, size) });
  }

  function append(leafHash) {
    check(arguments.length === 1 && count < MAX_LEAVES);
    hashValue(leafHash);
    check(!seen.has(leafHash));
    // Materialize a standalone digest string. A caller's substring can otherwise
    // keep an arbitrarily large parent string reachable through the tree.
    leafHash = Buffer.from(leafHash, 'hex').toString('hex');
    const index = count;
    let value = leafHash;
    let level = 0;
    for (;;) {
      const row = levels[level] ??= [];
      row.push(value);
      if (row.length % 2 !== 0) break;
      value = node(row[row.length - 2], value);
      level++;
    }
    seen.add(leafHash);
    count++;
    return Object.freeze({ index, leafHash, ...head() });
  }

  function inclusion(index, size) {
    check(arguments.length === 2);
    sizeValue(size);
    check(size <= count);
    position(index, size);
    const path = [];
    function visit(start, n) {
      if (n === 1) return;
      const k = split(n);
      if (index < start + k) {
        visit(start, k);
        path.push(range(start + k, n - k));
      } else {
        visit(start + k, n - k);
        path.push(range(start, k));
      }
    }
    visit(0, size);
    return encodePath(path);
  }

  function consistency(oldSize, newSize) {
    check(arguments.length === 2);
    sizeValue(oldSize);
    sizeValue(newSize);
    check(oldSize <= newSize && newSize <= count);
    const path = [];
    function visit(start, m, n, reuse) {
      if (m === n) {
        if (!reuse) path.push(range(start, n));
        return;
      }
      const k = split(n);
      if (m <= k) {
        visit(start, m, k, reuse);
        path.push(range(start + k, n - k));
      } else {
        visit(start + k, m - k, n - k, false);
        path.push(range(start, k));
      }
    }
    if (oldSize !== 0 && oldSize !== newSize) visit(0, oldSize, newSize, true);
    return encodePath(path);
  }

  return Object.freeze({ append, head, inclusion, consistency });
}

// No raw-hash admission capability escapes through the evidence-log API.
export function createEvidenceLog() {
  check(arguments.length === 0);
  const tree = createHashTree();
  function append(bundleText, trustedAnchorText) {
    check(arguments.length === 2);
    return tree.append(evidenceHash(bundleText, trustedAnchorText));
  }
  return Object.freeze({ append, head: tree.head, inclusion: tree.inclusion, consistency: tree.consistency });
}
