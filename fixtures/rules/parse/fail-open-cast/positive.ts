// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: nullish-coalescing default combined with a permissive cast.

export type PayoutMode = "live" | "test";

export function loadMode(raw: string | null): PayoutMode {
  const mode = (raw ?? "live") as PayoutMode;
  return mode;
}
