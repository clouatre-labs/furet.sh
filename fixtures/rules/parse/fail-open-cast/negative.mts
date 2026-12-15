// SPDX-License-Identifier: Apache-2.0
//! Negative fixture: parse result is validated, not silently defaulted.

export function load(raw: string): object {
  const parsed = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("invalid config");
  }
  return parsed;
}
