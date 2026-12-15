// SPDX-License-Identifier: Apache-2.0
//! Negative fixture: parse failure throws, no silent default.

export function load(text: string): object {
  const parsed = JSON.parse(text);
  if (typeof parsed !== "object") {
    throw new Error("invalid config");
  }
  return parsed;
}
