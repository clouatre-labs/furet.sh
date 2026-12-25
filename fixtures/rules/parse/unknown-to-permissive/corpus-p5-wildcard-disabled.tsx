// SPDX-License-Identifier: Apache-2.0
// Negative fixture: wildcard arm near a parse call fails closed
// (issue #118 p5, .tsx path scope — no-scope-creep lock for
// parse/unknown-to-permissive).

function isLive(raw: string): boolean {
  const cfg = parse(raw);
  switch (cfg.mode) {
    case "live":
      return true;
    default:
      return false;
  }
}
