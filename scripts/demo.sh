# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

# Seed a throwaway fixture repo that triggers visible Layer 0 findings,
# then run `furet review --base main` against it. Used by docs/demo.tape.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/target/release/furet"
repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT

# Isolate the fixture repo from host git config (global hooks like
# betterleaks would otherwise render their output into the recording).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

git -C "$repo" init -q -b main
git -C "$repo" config user.email demo@example.com
git -C "$repo" config user.name Demo
cat >"$repo/README.md" <<'EOF'
# demo
Base commit.
EOF
git -C "$repo" add .
git -C "$repo" commit -qm "chore: base commit"
git -C "$repo" checkout -qb demo/feature

mkdir -p "$repo/.github/workflows" "$repo/src"
cat >"$repo/.github/workflows/release.yml" <<'EOF'
name: release
on:
  push:
    tags: ["v*"]
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr merge --auto "$PR"
EOF

python3 - "$repo" <<'EOF'
import sys
lines = ["export function loadPort(raw: string): number {\n", "  return parseInt(raw) as number ?? 3000;\n", "}\n"]
lines += ["export const cfg = {};\n"] * 30
with open(sys.argv[1] + "/src/config.ts", "w") as f:
    f.writelines(lines)
EOF
git -C "$repo" add .
git -C "$repo" commit -qm "feat(demo): add release workflow and config loader"

cd "$repo"
if [ -x "$bin" ]; then
    env -u CLOUDFLARE_API_TOKEN -u CLOUDFLARE_ACCOUNT_ID "$bin" review --base main || true
else
    env -u CLOUDFLARE_API_TOKEN -u CLOUDFLARE_ACCOUNT_ID cargo run -q --release --manifest-path "$root/Cargo.toml" -- review --base main || true
fi
