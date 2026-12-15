// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: nullish default with a permissive cast (.mjs).

export function load(raw) {
  const m = JSON.parse(raw) ?? {} as object;
  return m;
}
