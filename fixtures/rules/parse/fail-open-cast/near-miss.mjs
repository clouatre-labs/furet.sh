// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: parseInt with a numeric fallback (not a silent object default).

export function port(raw) {
  const p = Number.parseInt(raw, 10) || 8080;
  return p;
}
