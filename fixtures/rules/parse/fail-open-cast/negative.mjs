// SPDX-License-Identifier: Apache-2.0
//! Negative fixture: parse failure rethrows with context.

export function load(raw) {
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error("invalid config", { cause: err });
  }
}
