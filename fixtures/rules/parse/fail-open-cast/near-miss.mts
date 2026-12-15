// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: nullish default without a cast (no permissive cast).

export function loadMode(raw: string): string {
  const mode = raw ?? "live";
  return mode;
}
