// SPDX-License-Identifier: Apache-2.0
// Positive fixture: parseInt falls back to the JS max-safe integer.

export function retries(raw) {
  const n = Number.parseInt(raw, 10) || Number.MAX_SAFE_INTEGER;
  return n;
}
