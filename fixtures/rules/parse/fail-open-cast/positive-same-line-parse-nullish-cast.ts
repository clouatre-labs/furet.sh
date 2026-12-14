// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: parse call with a nullish default and permissive cast on
//! the same line.

export type Mode = "live" | "test";

export function loadMode(raw: string): Mode {
  const m = JSON.parse(raw) ?? "live" as Mode;
  return m;
}
