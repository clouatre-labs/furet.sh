// SPDX-License-Identifier: Apache-2.0
// Positive fixture: bare catch swallows the parse failure with a
// permissive default on the next line.

export function retries(raw: string): number {
  try {
    return JSON.parse(raw);
  } catch {
    return MAX_RETRIES;
  }
}
