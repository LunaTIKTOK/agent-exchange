// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { runAudit, serializeAudit, verifyAuditJSON } from '../portable-work-audit/relay.mjs';
import {
  EMPTY_ROOT, MAX_LEAVES, createHashTree, createEvidenceLog, evidenceHash,
  verifyHashInclusion, verifyEvidenceInclusion, verifyConsistency
} from './evidence-log.mjs';

const reject = fn => assert.throws(fn, { message: 'Evidence log rejected.' });
const wire = JSON.stringify;
const flip = h => (h[0] === '0' ? '1' : '0') + h.slice(1);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = h => Buffer.from(h, 'hex');
const branch = (a, b) => sha(Buffer.concat([Buffer.of(1), raw(a), raw(b)]));
const leaf = i => sha(Buffer.concat([Buffer.of(0), Buffer.from(`synthetic-${i}`, 'ascii')]));
const leaves = Array.from({ length: 64 }, (_, i) => leaf(i));

// Independent oracle: pair adjacent nodes in rounds and promote a lone tail.
// Keep interval labels to derive paths by walking parent pointers, without
// using the implementation's largest-power split or proof recursion.
function oracle(values) {
  let row = values.map((hash, i) => ({ hash, start: i, end: i + 1 }));
  const bottom = row.slice();
  const intervals = new Map(row.map(v => [`${v.start}:${v.end}`, v]));
  while (row.length > 1) {
    const next = [];
    for (let i = 0; i < row.length; i += 2) {
      const a = row[i], b = row[i + 1];
      if (!b) { next.push(a); continue; }
      const parent = { hash: branch(a.hash, b.hash), start: a.start, end: b.end };
      a.parent = b.parent = parent;
      a.sibling = b;
      b.sibling = a;
      intervals.set(`${parent.start}:${parent.end}`, parent);
      next.push(parent);
    }
    row = next;
  }
  function ascend(v) {
    const path = [];
    while (v.parent) { path.push(v.sibling.hash); v = v.parent; }
    return path;
  }
  return {
    root: row[0]?.hash ?? sha(Buffer.alloc(0)),
    inclusion: i => ascend(bottom[i]),
    consistency(m) {
      if (m === 0 || m === values.length) return [];
      // The lowest set bit identifies the last complete block of the prefix.
      const width = m & -m;
      const block = intervals.get(`${m - width}:${m}`);
      assert.ok(block);
      return [...(width === m ? [] : [block.hash]), ...ascend(block)];
    }
  };
}

function framed(bundle, anchor) {
  // Independent byte construction with explicit big-endian hexadecimal lengths.
  const b = Buffer.from(bundle), a = Buffer.from(anchor);
  const u32 = n => Buffer.from(n.toString(16).padStart(8, '0'), 'hex');
  return sha(Buffer.concat([
    Buffer.from([0]), Buffer.from('astra/exact-portable-evidence/v1\0', 'ascii'),
    Buffer.from([1]), u32(b.length), b, Buffer.from([2]), u32(a.length), a
  ]));
}

function populated(values = leaves) {
  const tree = createHashTree();
  for (const hash of values) tree.append(hash);
  return tree;
}

test('empty and singleton vectors', () => {
  assert.equal(EMPTY_ROOT, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const zeroLeaf = sha(Buffer.of(0));
  assert.equal(zeroLeaf, '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d');
  const tree = createHashTree();
  assert.deepEqual(tree.head(), { size: 0, root: EMPTY_ROOT });
  assert.equal(tree.consistency(0, 0), '[]');
  assert.equal(verifyConsistency(0, EMPTY_ROOT, 0, EMPTY_ROOT, '[]'), true);
  reject(() => tree.inclusion(0, 0));
  reject(() => verifyHashInclusion(zeroLeaf, 0, 0, EMPTY_ROOT, '[]'));
  tree.append(zeroLeaf);
  assert.equal(tree.head().root, zeroLeaf);
  assert.equal(tree.inclusion(0, 1), '[]');
  assert.equal(verifyHashInclusion(zeroLeaf, 0, 1, zeroLeaf, '[]'), true);
  reject(() => verifyHashInclusion(zeroLeaf, 0, 1, zeroLeaf, wire([zeroLeaf])));
  reject(() => tree.append(zeroLeaf));
  assert.equal(tree.head().size, 1);
});

test('seven-leaf explicit topology and proof vectors', () => {
  const [a,b,c,d,e,f,g] = leaves;
  const ab = branch(a,b), cd = branch(c,d), ef = branch(e,f);
  const abcd = branch(ab,cd), efg = branch(ef,g);
  const root = branch(abcd,efg);
  const tree = populated(leaves.slice(0,7));
  assert.equal(tree.head().root, root);
  const paths = [
    [b,cd,efg], [a,cd,efg], [d,ab,efg], [c,ab,efg],
    [f,g,abcd], [e,g,abcd], [ef,abcd]
  ];
  const prefixes = [
    [], [b,cd,efg], [cd,efg], [c,d,ab,efg],
    [efg], [e,f,g,abcd], [ef,g,abcd], []
  ];
  paths.forEach((path,i) => {
    assert.equal(tree.inclusion(i,7), wire(path));
    assert.equal(verifyHashInclusion(leaves[i],i,7,root,wire(path)), true);
  });
  prefixes.forEach((path,m) => {
    assert.equal(tree.consistency(m,7), wire(path));
    assert.equal(verifyConsistency(m,oracle(leaves.slice(0,m)).root,7,root,wire(path)), true);
  });
});

test('all inclusion positions and prefix pairs through 64 against independent oracle', () => {
  const tree = createHashTree();
  const refs = [oracle([])];
  for (let n = 1; n <= 64; n++) {
    const receipt = tree.append(leaves[n - 1]);
    const ref = oracle(leaves.slice(0,n));
    refs.push(ref);
    assert.deepEqual(receipt, { index: n - 1, leafHash: leaves[n - 1], size: n, root: ref.root });
    assert.deepEqual(tree.head(), { size: n, root: ref.root });
  }
  for (let n = 1; n <= 64; n++) {
    const ref = refs[n];
    assert.equal(tree.head(n).root, ref.root);
    for (let i = 0; i < n; i++) {
      const path = ref.inclusion(i), proof = tree.inclusion(i,n);
      assert.equal(proof, wire(path));
      assert.ok(path.length <= Math.ceil(Math.log2(n)));
      const verify = p => verifyHashInclusion(leaves[i],i,n,ref.root,p);
      assert.equal(verify(proof), true);
      reject(() => verify(wire([...path, leaves[0]])));
      if (path.length) {
        reject(() => verify(wire(path.slice(0,-1))));
        for (let j = 0; j < path.length; j++) {
          const bad = path.slice(); bad[j] = flip(bad[j]);
          reject(() => verify(wire(bad)));
        }
      }
      if (path.length > 1) reject(() => verify(wire(path.toReversed())));
    }
    for (let m = 0; m <= n; m++) {
      const path = ref.consistency(m), proof = tree.consistency(m,n);
      assert.equal(proof, wire(path));
      assert.ok(path.length <= Math.ceil(Math.log2(n)) + 1);
      const verify = p => verifyConsistency(m,refs[m].root,n,ref.root,p);
      assert.equal(verify(proof), true);
      reject(() => verify(wire([...path, leaves[0]])));
      if (path.length) {
        reject(() => verify(wire(path.slice(0,-1))));
        for (let j = 0; j < path.length; j++) {
          const bad = path.slice(); bad[j] = flip(bad[j]);
          reject(() => verify(wire(bad)));
        }
      }
      if (path.length > 1) reject(() => verify(wire(path.toReversed())));
    }
  }
});

test('malformed encodings, pathological bounds, wrong positions and pins', () => {
  const tree = populated();
  const h = tree.head(7), old = tree.head(3);
  const proof = tree.inclusion(0,7);
  const badProofs = [
    undefined, null, 42, [], {}, Buffer.from('[]'), '', ' ', '[', 'null', '{}',
    ' []', '[]\n', '[ ]', '\uFEFF[]', wire([null]), wire([1]), wire([{}]),
    wire([leaves[0].toUpperCase()]), wire(['0'.repeat(63)]), wire(['0'.repeat(65)]),
    wire(['z'.repeat(64)]), wire([leaves[0] + '\n']), wire([[leaves[0]]]),
    wire(Array(22).fill(leaves[0])), '['.repeat(2000), ' '.repeat(1048577),
    wire({ root: h.root, size: 7, path: JSON.parse(proof) }),
    proof.replace('[', '[ '), proof.replace(proof[2], '\\u00' + proof.charCodeAt(2).toString(16))
  ];
  for (const p of badProofs) {
    reject(() => verifyHashInclusion(leaves[0],0,7,h.root,p));
    reject(() => verifyConsistency(3,old.root,7,h.root,p));
  }
  for (const n of [-1,-0,1.5,NaN,Infinity,-Infinity,MAX_LEAVES+1,Number.MAX_SAFE_INTEGER,1n,'1',null,undefined,{}]) {
    reject(() => tree.head(n));
    reject(() => tree.inclusion(n,7));
    reject(() => tree.inclusion(0,n));
    reject(() => tree.consistency(n,7));
    reject(() => tree.consistency(0,n));
    reject(() => verifyHashInclusion(leaves[0],0,n,h.root,proof));
    reject(() => verifyConsistency(n,old.root,7,h.root,'[]'));
    reject(() => verifyConsistency(0,EMPTY_ROOT,n,h.root,'[]'));
  }
  for (const bad of [null,0,{},Buffer.alloc(32),'', 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), h.root+'\n']) {
    reject(() => tree.append(bad));
    reject(() => verifyHashInclusion(bad,0,7,h.root,proof));
    reject(() => verifyHashInclusion(leaves[0],0,7,bad,proof));
    reject(() => verifyConsistency(3,bad,7,h.root,tree.consistency(3,7)));
  }
  reject(() => tree.head(65));
  reject(() => tree.inclusion(7,7));
  reject(() => tree.inclusion(0,65));
  reject(() => tree.consistency(7,6));
  reject(() => tree.consistency(1,65));
  reject(() => verifyHashInclusion(leaves[0],1,7,h.root,proof));
  // Sizes 6 and 7 induce the same directions and depth at index zero.
  // An opaque sibling digest cannot authenticate its own subtree size.
  assert.equal(verifyHashInclusion(leaves[0],0,6,h.root,proof),true);
  reject(() => verifyHashInclusion(leaves[0],0,6,tree.head(6).root,proof));
  reject(() => verifyHashInclusion(leaves[0],0,4,h.root,proof));
  reject(() => verifyHashInclusion(flip(leaves[0]),0,7,h.root,proof));
  reject(() => verifyHashInclusion(leaves[0],0,7,flip(h.root),proof));
  reject(() => verifyHashInclusion(leaves[0],0,7,h.root,proof,'extra'));
  reject(() => verifyConsistency(0,flip(EMPTY_ROOT),7,h.root,'[]'));
  reject(() => verifyConsistency(0,EMPTY_ROOT,0,flip(EMPTY_ROOT),'[]'));
  reject(() => verifyConsistency(7,h.root,7,flip(h.root),'[]'));
  reject(() => verifyConsistency(0,EMPTY_ROOT,7,h.root,wire([h.root])));
  reject(() => verifyConsistency(7,h.root,7,h.root,wire([h.root])));
  reject(() => verifyConsistency(7,h.root,7,h.root,'[]',true));
  assert.equal(tree.head().size,64);
});

test('canonical encoding is required even for otherwise valid proofs', () => {
  const tree = populated();
  const root = tree.head(7).root;
  const cases = [
    [tree.inclusion(0,7), p => verifyHashInclusion(leaves[0],0,7,root,p)],
    [tree.consistency(3,7), p => verifyConsistency(3,tree.head(3).root,7,root,p)]
  ];
  for (const [proof, verify] of cases) {
    assert.equal(verify(proof),true);
    for (const alternate of [
      ' ' + proof, proof + '\n', proof.replace(',', ', '),
      proof.slice(0,2) + '\\u00' + proof.charCodeAt(2).toString(16) + proof.slice(3)
    ]) {
      assert.deepEqual(JSON.parse(alternate),JSON.parse(proof));
      reject(() => verify(alternate));
    }
  }
  for (const p of ['[ ]',' []','[]\n']) {
    reject(() => verifyHashInclusion(leaves[0],0,1,leaves[0],p));
    reject(() => verifyConsistency(0,EMPTY_ROOT,7,root,p));
    reject(() => verifyConsistency(7,root,7,root,p));
  }
});

test('frozen APIs, detached methods and immutable historical receipts', () => {
  const tree = createHashTree(), log = createEvidenceLog();
  const {append,head,inclusion,consistency} = tree;
  const receipt = append(leaves[0]), prior = head();
  for (const value of [tree,log,receipt,prior,log.head()]) {
    assert.ok(Object.isFrozen(value));
    assert.throws(() => { value.injected = true; },TypeError);
  }
  assert.throws(() => { log.append = append; },TypeError);
  assert.throws(() => { receipt.root = leaves[1]; },TypeError);
  append(leaves[1]);
  assert.deepEqual(prior,{size:1,root:leaves[0]});
  assert.deepEqual(head(1),prior);
  assert.equal(receipt.root,prior.root);
  assert.equal(inclusion(0,1),'[]');
  assert.equal(consistency(1,2),wire([leaves[1]]));
  reject(() => head(undefined));
  reject(() => append(leaves[2],true));
  reject(() => inclusion(0,2,true));
  reject(() => consistency(1,2,true));
  reject(() => log.append(leaves[0]));
  assert.equal(log.head().size,0);
});

test('maximum depth verification without allocating a million leaves', () => {
  const path = Array.from({length:20},(_,i) => leaf(100+i));
  let root = leaves[0];
  for (const sibling of path) root = branch(root,sibling);
  assert.equal(verifyHashInclusion(leaves[0],0,MAX_LEAVES,root,wire(path)),true);
  assert.equal(verifyConsistency(1,leaves[0],MAX_LEAVES,root,wire(path)),true);
  const last = leaf(999);
  const siblings = Array.from({length:20},(_,i) => leaf(200+i));
  let old = last, next = branch(last,siblings[0]);
  for (let i=1;i<siblings.length;i++) {
    old = branch(siblings[i],old);
    next = branch(siblings[i],next);
  }
  const maximal = wire([last,...siblings]);
  assert.equal(verifyConsistency(MAX_LEAVES-1,old,MAX_LEAVES,next,maximal),true);
  reject(() => verifyConsistency(MAX_LEAVES-1,old,MAX_LEAVES,next,wire(siblings)));
});

// Independent virtual tree. Each round pairs adjacent blocks, promoting an
// unmatched tail. Only the selected block and its siblings need storage.
function virtualProof(n, index, width = 1) {
  const block = (start,end) => sha(Buffer.from(`interval/${start}/${end}`, 'ascii'));
  let slot = Math.floor(index / width);
  let count = Math.ceil(n / width);
  const seed = block(slot * width,Math.min(n,(slot + 1) * width));
  let root = seed, prefix = seed;
  const path = [];
  while (count > 1) {
    const other = slot ^ 1;
    if (other < count) {
      const sibling = block(other * width,Math.min(n,(other + 1) * width));
      path.push(sibling);
      if (slot & 1) {
        root = branch(sibling,root);
        prefix = branch(sibling,prefix);
      } else root = branch(root,sibling);
    }
    slot = Math.floor(slot / 2);
    count = Math.ceil(count / 2);
    width *= 2;
  }
  return {seed,root,prefix,path};
}

test('virtual proof verification across every supported height and ragged boundary', () => {
  const sizes = new Set([MAX_LEAVES,MAX_LEAVES-1,699051,873813]);
  for (let k = 1; k <= MAX_LEAVES; k *= 2) {
    for (const n of [k-1,k,k+1]) if (n > 0 && n <= MAX_LEAVES) sizes.add(n);
  }
  for (const n of sizes) {
    const points = new Set([0,1,n-1,n-2,Math.floor(n/3),Math.floor(n/2),Math.floor(2*n/3)]);
    for (let k = 1; k < n; k *= 2) {
      for (const i of [k-1,k,k+1,n-k]) points.add(i);
    }
    for (const i of points) {
      if (i < 0 || i >= n) continue;
      const v = virtualProof(n,i);
      assert.ok(v.path.length <= 20);
      assert.equal(verifyHashInclusion(v.seed,i,n,v.root,wire(v.path)),true);
      reject(() => verifyHashInclusion(v.seed,i,n,flip(v.root),wire(v.path)));
      if (i === 0) continue;
      const width = i & -i;
      const p = virtualProof(n,i-width,width);
      const proof = wire(width === i ? p.path : [p.seed,...p.path]);
      assert.equal(verifyConsistency(i,p.prefix,n,p.root,proof),true);
      reject(() => verifyConsistency(i,flip(p.prefix),n,p.root,proof));
      reject(() => verifyConsistency(i,p.prefix,n,flip(p.root),proof));
    }
  }
});

test('larger historical trees agree with bottom-up oracle around the 4096 boundary', () => {
  const values = Array.from({length:4097},(_,i) => leaf(i));
  const tree = populated(values);
  const heads = new Map();
  const rootAt = m => {
    if (!heads.has(m)) heads.set(m,oracle(values.slice(0,m)).root);
    return heads.get(m);
  };
  for (const n of [4095,4096,4097]) {
    const ref = oracle(values.slice(0,n));
    assert.equal(tree.head(n).root,ref.root);
    for (const i of [0,1,2,3,1023,1024,2047,2048,2049,n-2,n-1]) {
      const inclusion = wire(ref.inclusion(i));
      assert.equal(tree.inclusion(i,n),inclusion);
      assert.equal(verifyHashInclusion(values[i],i,n,ref.root,inclusion),true);
      const consistency = wire(ref.consistency(i));
      assert.equal(tree.consistency(i,n),consistency);
      assert.equal(verifyConsistency(i,rootAt(i),n,ref.root,consistency),true);
    }
  }
});

test('independently retained prior head rejects rollback and divergent prefixes', () => {
  const honest = populated();
  const trusted = Object.freeze({ ...honest.head(13) });
  const current = honest.head(32);
  assert.equal(verifyConsistency(trusted.size,trusted.root,current.size,current.root,honest.consistency(13,32)),true);
  const stale = honest.head(12);
  reject(() => verifyConsistency(trusted.size,trusted.root,stale.size,stale.root,'[]'));
  const altered = leaves.slice();
  altered[5] = leaf(1000);
  const fork = populated(altered);
  const rival = fork.head(32);
  assert.notEqual(fork.head(13).root,trusted.root);
  reject(() => verifyConsistency(13,trusted.root,13,fork.head(13).root,'[]'));
  reject(() => verifyConsistency(13,trusted.root,32,rival.root,fork.consistency(13,32)));
  reject(() => verifyConsistency(13,trusted.root,32,rival.root,honest.consistency(13,32)));
  reject(() => verifyConsistency(13,trusted.root,32,current.root,fork.consistency(13,32)));
  // A fork after the retained prefix is consistent with that prefix alone.
  const later = leaves.slice(); later[20] = leaf(1001);
  const alternative = populated(later);
  assert.equal(verifyConsistency(13,trusted.root,32,alternative.head(32).root,alternative.consistency(13,32)),true);
  reject(() => verifyConsistency(32,current.root,32,alternative.head(32).root,'[]'));
});

test('document admission rejects non-string, ill-formed and oversized inputs', () => {
  const log = createEvidenceLog();
  for (const bad of [undefined,null,{},[],Buffer.from('{}'),new String('{}'),'', '\ud800', 'x'.repeat(1048577), 'é'.repeat(524289)]) {
    reject(() => log.append(bad,'{}'));
    reject(() => log.append('{}',bad));
  }
  reject(() => log.append('{}','{}'));
  reject(() => log.append('{}','{}',true));
  assert.deepEqual(log.head(),{size:0,root:EMPTY_ROOT});
});

test('two separately certified synthetic evidence documents and external anchors', {timeout:240000}, async () => {
  async function fixture() {
    const {bundle,anchor} = await runAudit();
    const serialized = serializeAudit(bundle,anchor);
    return Object.freeze({bundle:serialized.bundle,anchor:serialized.anchor});
  }
  const first = await fixture();
  const second = await fixture();
  assert.notEqual(first.anchor,second.anchor);
  assert.notEqual(first.bundle,second.bundle);
  const anchors = Object.freeze([first.anchor,second.anchor]);
  const a = framed(first.bundle,anchors[0]);
  const b = framed(second.bundle,anchors[1]);
  const pinnedOne = Object.freeze({size:1,root:a});
  const pinnedTwo = Object.freeze({size:2,root:branch(a,b)});
  const log = createEvidenceLog();
  const one = log.append(first.bundle,anchors[0]);
  assert.deepEqual(one,{index:0,leafHash:a,...pinnedOne});
  const two = log.append(second.bundle,anchors[1]);
  assert.deepEqual(two,{index:1,leafHash:b,...pinnedTwo});
  assert.deepEqual(log.head(1),pinnedOne);
  assert.deepEqual(log.head(),pinnedTwo);
  assert.equal(log.inclusion(0,2),wire([b]));
  assert.equal(log.inclusion(1,2),wire([a]));
  assert.equal(log.consistency(1,2),wire([b]));
  assert.equal(verifyConsistency(1,pinnedOne.root,2,pinnedTwo.root,log.consistency(1,2)),true);
  assert.equal(verifyEvidenceInclusion(first.bundle,anchors[0],0,1,pinnedOne.root,'[]'),true);
  assert.equal(verifyEvidenceInclusion(first.bundle,anchors[0],0,2,pinnedTwo.root,log.inclusion(0,2)),true);
  assert.equal(verifyEvidenceInclusion(second.bundle,anchors[1],1,2,pinnedTwo.root,log.inclusion(1,2)),true);
  reject(() => log.append(first.bundle,anchors[0]));
  reject(() => log.append(first.bundle,anchors[1]));
  reject(() => verifyEvidenceInclusion(first.bundle,anchors[1],0,2,pinnedTwo.root,wire([b])));
  reject(() => verifyEvidenceInclusion(second.bundle,anchors[1],0,2,pinnedTwo.root,wire([b])));
  reject(() => verifyEvidenceInclusion(first.bundle,anchors[0],0,2,flip(pinnedTwo.root),wire([b])));
  reject(() => verifyEvidenceInclusion(first.bundle,anchors[0],0,2,pinnedTwo.root,wire([a])));
  const changed = JSON.parse(first.bundle);
  const vote = changed.episodes[0].certificate.votes[0];
  vote.signature = flip(vote.signature);
  const damaged = wire(changed);
  assert.notEqual(framed(damaged,anchors[0]),a);
  assert.throws(() => verifyAuditJSON(damaged,anchors[0]),{message:'Audit rejected.'});
  reject(() => log.append(damaged,anchors[0]));
  reject(() => verifyEvidenceInclusion(damaged,anchors[0],0,2,pinnedTwo.root,wire([b])));
  // Even a matching mathematical commitment cannot bypass audit replay.
  reject(() => verifyEvidenceInclusion(damaged,anchors[0],0,1,framed(damaged,anchors[0]),'[]'));
  const reordered = JSON.parse(first.bundle);
  reordered.history[0].certificate.votes.reverse();
  assert.notEqual(framed(wire(reordered),anchors[0]),a);
  reject(() => evidenceHash(wire(reordered),anchors[0]));
  const parsed = JSON.parse(first.bundle);
  const alternateOrder = wire(Object.fromEntries(Object.entries(parsed).reverse()));
  assert.deepEqual(JSON.parse(alternateOrder),parsed);
  assert.notEqual(alternateOrder,first.bundle);
  for (const text of [first.bundle+'\n',' '+first.bundle,'\uFEFF'+first.bundle,alternateOrder,'{"episodes":[],'+first.bundle.slice(1)]) {
    const matching = framed(text,anchors[0]);
    assert.notEqual(matching,a);
    reject(() => verifyEvidenceInclusion(text,anchors[0],0,1,matching,'[]')); 
  }
  const parsedAnchor = JSON.parse(anchors[0]);
  const reversedAnchor = wire(Object.fromEntries(Object.entries(parsedAnchor).reverse()));
  const alternatives = [anchors[0]+'\n',' '+anchors[0],'\uFEFF'+anchors[0]];
  if (reversedAnchor !== anchors[0]) alternatives.push(reversedAnchor);
  for (const text of alternatives) {
    const matching = framed(first.bundle,text);
    assert.notEqual(matching,a);
    reject(() => verifyEvidenceInclusion(first.bundle,text,0,1,matching,'[]'));
  }
  reject(() => verifyEvidenceInclusion(first.bundle,anchors[1],0,1,framed(first.bundle,anchors[1]),'[]'));
  reject(() => evidenceHash(anchors[0],first.bundle));
  reject(() => evidenceHash(first.bundle,anchors[0],true));
  reject(() => verifyEvidenceInclusion(first.bundle,anchors[0],0,1,a,'[]',true));
  const changedAnchor = JSON.parse(anchors[0]);
  changedAnchor.workTips[0].digest = flip(changedAnchor.workTips[0].digest);
  assert.notEqual(framed(first.bundle,wire(changedAnchor)),a);
  reject(() => log.append(first.bundle,wire(changedAnchor)));
  assert.deepEqual(log.head(),pinnedTwo);
  const output = wire([one,two,log.head(),log.inclusion(0,2),log.consistency(1,2)]);
  for (const value of [first.bundle,first.anchor,second.bundle,second.anchor,vote.signature]) assert.equal(output.includes(value),false);
  assert.deepEqual(Object.keys(log).sort(),['append','consistency','head','inclusion']);
});
