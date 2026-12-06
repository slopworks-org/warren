#!/bin/bash
# The whole gate, as CI and the pre-commit hook run it: scripts/check.sh
# One step: scripts/check.sh clippy. Linux-only code (netlink, TUN) is linted
# and tested only on Linux, so on macOS run it through scripts/linux.sh too.
set -euo pipefail
cd "$(dirname "$0")/.."

step_docs() {
    [ -f AGENTS.md ] && [ ! -L AGENTS.md ] || {
        echo "AGENTS.md must be a regular file" >&2
        exit 1
    }
    [ ! -e CLAUDE.md ] && [ ! -L CLAUDE.md ] || {
        echo "CLAUDE.md must not exist (use AGENTS.md)" >&2
        exit 1
    }
}
step_format() { cargo fmt --all --check; }
step_clippy() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
step_test() {
    cargo test --workspace --locked
    if [[ $(uname -s) == Linux && $EUID == 0 ]]; then
        step_test_root
    fi
}
step_test_root() { cargo test --locked -p warren-agent -- --ignored; }

steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(docs format clippy test)
for step in "${steps[@]}"; do
    echo "==> $step"
    "step_$step"
done
