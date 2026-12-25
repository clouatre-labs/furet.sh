// SPDX-License-Identifier: Apache-2.0
// Positive fixture: TSX component parses a prop and falls back to the
// JS max-safe integer (issue #118 p5, .tsx path scope).

export function Retries({ raw }: { raw: string }) {
  const n = Number.parseInt(raw, 10) || Number.MAX_SAFE_INTEGER;
  return <span retries={n} />;
}
