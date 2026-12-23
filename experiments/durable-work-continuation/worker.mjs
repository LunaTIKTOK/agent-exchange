// SPDX-License-Identifier: MIT
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { openJournal } from './journal.mjs';

const scope = 'Protocol evidence only. Does not prove truthful, useful or satisfactory work.';

// Commit to exact serialized inputs without interpreting or verifying the proof.
export function inputIntent(bundle, anchor) {
  if (typeof bundle !== 'string' || !bundle || !bundle.isWellFormed() ||
      typeof anchor !== 'string' || !anchor || !anchor.isWellFormed()) {
    throw new TypeError('Well-formed serialized bundle and anchor required');
  }
  const input = JSON.stringify(['verify_encrypted_work', 'input', 1, bundle, anchor]);
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function verified(receipt, digest) {
  return receipt !== null && typeof receipt === 'object' &&
    !Array.isArray(receipt) &&
    typeof digest === 'string' && /^[0-9a-fA-F]{64}$/.test(digest) &&
    receipt.status === 'VERIFIED' &&
    receipt.evidence_digest === digest &&
    receipt.verified_against_independent_pin === true &&
    receipt.scope === scope &&
    receipt.payment_authorized === false &&
    receipt.authority_granted === false;
}

export async function continueVerification(journal, id, bundle, anchor, evidenceHash, verify) {
  const intent = inputIntent(bundle, anchor);
  const row = journal.register(id, intent);
  if (row.state === 'completed') {
    const receipt = JSON.parse(row.result);
    if (!verified(receipt, row.evidence)) {
      throw new Error('Stored receipt does not match journal evidence');
    }
    return { source: 'stored', receipt, attempt_id: row.attempt_id };
  }
  if (row.state !== 'pending') {
    return { source: row.recommendation, attempt_id: row.attempt_id };
  }

  const { attempt_id } = journal.begin(id, intent);
  const reply = await verify(bundle, anchor);
  const receipt = reply?.structuredContent;
  const unresolved = { source: 'unresolved', attempt_id, receipt: receipt ?? null };
  if (reply?.isError === true || !verified(receipt, receipt?.evidence_digest)) {
    return unresolved;
  }

  // evidenceHash verifies the proof and can reject even a claimed VERIFIED reply.
  let digest;
  try {
    digest = evidenceHash(bundle, anchor);
  } catch {
    return unresolved;
  }
  if (!verified(receipt, digest)) return unresolved;

  // Persist only the checked protocol fields.
  const accepted = {
    status: receipt.status,
    evidence_digest: receipt.evidence_digest,
    verified_against_independent_pin: receipt.verified_against_independent_pin,
    scope: receipt.scope,
    payment_authorized: receipt.payment_authorized,
    authority_granted: receipt.authority_granted
  };
  journal.complete(id, intent, attempt_id, JSON.stringify(accepted), digest);
  return { source: 'verified', receipt: accepted, attempt_id };
}

async function main() {
  const [mode, filename] = process.argv.slice(2);
  const modes = ['exit-after-begin', 'exit-after-complete', 'exit-after-no-effect',
    'exit-after-checkpoint', 'reopen', 'history', 'replay-verification'];
  if (!filename || !modes.includes(mode)) throw new Error('Expected worker mode and database path');
  const journal = openJournal(filename);
  const id = 'synthetic-1';
  const intent = 'produce synthetic sample A';
  try {
    if (mode === 'reopen' || mode === 'history') {
      const value = mode === 'reopen' ? journal.read(id, intent) : journal.history(id, intent);
      console.log(JSON.stringify(value));
      return;
    }
    if (mode === 'replay-verification') {
      const input = JSON.parse(readFileSync(0, 'utf8'));
      let calls = 0;
      let digestCalls = 0;
      const value = await continueVerification(journal, input.id, input.bundle, input.anchor,
        () => {
          digestCalls++;
          throw new Error('Unexpected evidenceHash invocation after restart');
        }, async () => {
          calls++;
          throw new Error('Unexpected verifier invocation after restart');
        });
      console.log(JSON.stringify({ value, calls, digestCalls }));
      return;
    }
    journal.register(id, intent);
    if (mode === 'exit-after-checkpoint') {
      journal.checkpoint(id, intent);
      process.exit(73);
    }
    const { attempt_id } = journal.begin(id, intent);
    if (mode === 'exit-after-complete') {
      journal.complete(id, intent, attempt_id, 'sample-A', 'synthetic observation A');
    } else if (mode === 'exit-after-no-effect') {
      journal.reconcile(id, intent, {
        attempt_id, outcome: 'confirmed_no_effect',
        evidence: `synthetic zero effects for attempt ${attempt_id}`
      });
    }
    // Exit immediately after COMMIT without running the finally block.
    process.exit(73);
  } finally {
    journal.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
