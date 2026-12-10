#!/usr/bin/env bash
# Mirror portable checks useful on Linux CI (see .github/workflows/ci-unix.yml).
# Run from repository root: bash scripts/linux-portable-validation.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== rustfmt (check) =="
cargo fmt --all --check

echo "== Cargo.lock =="
cargo metadata --locked --format-version 1 >/dev/null

echo "== clippy portable crates =="
cargo clippy -p psign-core -p psign-signing -p psign-websign -p psign-ffi \
  --all-targets --locked -- -D warnings

echo "== clippy psign-signing (no-default-features) =="
cargo clippy -p psign-signing --no-default-features --all-targets --locked -- -D warnings

echo "== clippy psign-signing (all-features) =="
cargo clippy -p psign-signing --all-features --all-targets --locked -- -D warnings

echo "== clippy psign-websign (no-default-features) =="
cargo clippy -p psign-websign --no-default-features --all-targets --locked -- -D warnings

echo "== clippy psign lib =="
cargo clippy -p psign --lib --locked -- -D warnings

echo "== unit tests: psign-core =="
cargo test -p psign-core --locked

echo "== unit & integration tests: psign-signing (no-default-features & all-features) =="
cargo test -p psign-signing --no-default-features --locked
cargo test -p psign-signing --all-features --locked

echo "== unit tests: psign-websign (default & no-default-features) =="
cargo test -p psign-websign --locked
cargo test -p psign-websign --no-default-features --locked
cargo test -p psign --test websign --locked

echo "== unit tests: psign-ffi =="
cargo test -p psign-ffi --all-features --locked

echo "== integration: psign-tool portable (digest-cli) =="
cargo test -p psign --test cli_pe_digest --locked

echo "== integration: psign-tool code planner =="
cargo test -p psign --test code_command --locked

echo "== integration: MSIX/AppX edge-case portable corpus =="
cargo test -p psign --test msix_edge_cases_portable --locked

echo "== integration: psign-tool portable (artifact-signing-rest) =="
cargo test -p psign --test cli_pe_digest --features artifact-signing-rest --locked

echo "== integration: psign-tool portable + psign-server (artifact-signing-rest) =="
cargo test -p psign --test cli_pe_digest --features timestamp-server,artifact-signing-rest --locked psign_server_artifact

echo "== integration: psign-tool portable (azure-kv-sign-portable) =="
cargo test -p psign --test cli_pe_digest --features azure-kv-sign --locked

echo "== integration: psign-tool portable + psign-server (azure-kv-sign-portable) =="
cargo test -p psign --test cli_pe_digest --features timestamp-server,azure-kv-sign --locked psign_server_azure_key_vault_signs_digest_for_portable_cli

echo "== integration: psign-tool portable (timestamp-http) =="
cargo test -p psign --test cli_pe_digest --features timestamp-http --locked

echo "== psign library tests (argv / response files) =="
cargo test -p psign --lib --locked

echo "== check psign binaries + lib =="
cargo check -p psign --bins --lib --locked

echo "== OK: linux portable validation complete =="
