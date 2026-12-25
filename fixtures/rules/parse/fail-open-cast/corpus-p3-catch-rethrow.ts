// SPDX-License-Identifier: Apache-2.0
// Negative fixture: bare catch rethrows the parse failure with context.

export function load(raw: string): Config {
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error("invalid config", { cause: err });
  }
}
