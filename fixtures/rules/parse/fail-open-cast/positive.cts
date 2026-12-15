// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: parse with a silent empty-object fallback (.cts).

export function load(text: string): object {
  const cfg = JSON.parse(text) || {};
  return cfg;
}
