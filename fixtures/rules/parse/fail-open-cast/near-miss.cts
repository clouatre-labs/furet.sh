// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: nullish default from a function call, no cast.

export function fallback(): object {
  return {};
}

export function load(text: string): object {
  const cfg = JSON.parse(text) ?? fallback();
  return cfg;
}
