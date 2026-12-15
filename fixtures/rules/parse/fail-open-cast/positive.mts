// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: nullish default combined with a permissive cast (.mts).

export type Mode = "live" | "test";

export function loadMode(raw: string): Mode {
  const m = JSON.parse(raw) ?? "live" as Mode;
  return m;
}
