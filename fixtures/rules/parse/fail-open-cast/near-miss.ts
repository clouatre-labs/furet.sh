// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: nullish default without a cast, and a cast without a
//! nullish default — neither should fire.

export type PayoutMode = "live" | "test";

export function loadMode(raw: string | null): PayoutMode {
  const mode: PayoutMode = raw ?? "live";
  return mode;
}

export function castOnly(raw: string): PayoutMode {
  return raw as PayoutMode;
}

export function parseNullishNoCast(raw: string): PayoutMode {
  const m = JSON.parse(raw) ?? defaultMode();
  return m;
}
