// SPDX-License-Identifier: MIT
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';

export const MAX_BUNDLE = 1024 * 1024;
export const SCOPE = 'Protocol evidence only. Does not prove truthful, useful or satisfactory work.';

const limitations = Object.freeze({
  scope: SCOPE,
  payment_authorized: false,
  authority_granted: false
});

export const REJECTED = Object.freeze({
  status: 'REJECTED',
  evidence_digest: null,
  verified_against_independent_pin: false,
  ...limitations
});

// The operator supplies the immutable pin once, outside the tool interface.
export function createVerifier(trustedAnchorText) {
  if (typeof trustedAnchorText !== 'string' || !trustedAnchorText.length) {
    throw new Error('Trusted anchor required.');
  }

  return function verify(bundleText) {
    if (arguments.length !== 1 || typeof bundleText !== 'string' ||
        !bundleText.length || bundleText.length > MAX_BUNDLE ||
        !bundleText.isWellFormed() || Buffer.byteLength(bundleText) > MAX_BUNDLE) {
      return REJECTED;
    }
    try {
      // Historical proof replay and exact document commitment happen here.
      const digest = evidenceHash(bundleText, trustedAnchorText);
      if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) return REJECTED;
      return Object.freeze({
        status: 'VERIFIED',
        evidence_digest: digest,
        verified_against_independent_pin: true,
        ...limitations
      });
    } catch {
      return REJECTED;
    }
  };
}
