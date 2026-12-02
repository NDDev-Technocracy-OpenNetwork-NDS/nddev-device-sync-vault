set shell := ["bash", "-euo", "pipefail", "-c"]

# Source-only; setup prepares locked packages before this recipe.
check: browser-check
    cargo fmt --check
    cargo deny --frozen check licenses sources

# The large debug acceptance future needs a bounded test-runner thread stack.
# This does not change application/runtime thread stacks or process limits.
native-acceptance:
    RUST_MIN_STACK=8388608 cargo test --locked --features development-http --lib actual_native_vault_outbox_backend_and_process_recreation -- --ignored

legacy-schema-one-acceptance:
    RUST_MIN_STACK=8388608 cargo test --locked --features development-http --lib actual_native_schema_one_unsequenced_heads_replay -- --ignored

replica-admission-acceptance:
    cargo test --locked --features development-http --lib actual_native_replica_admission_preserves_pending_and_local_reads -- --ignored

# Joined actual local reads, original lifetime denial and same-owner renewal.
local-read-acceptance:
    RUST_MIN_STACK=8388608 cargo test --locked --features development-http --lib client::local_read_acceptance::actual_local_read_publication_retains_original_lifetime -- --ignored --exact --test-threads=1

replica-owner-acceptance:
    cargo test --locked --features development-http --lib actual_native_owner_has_fresh_followers_and_hands_off -- --ignored

retained-runtime-acceptance:
    cargo test --locked --features development-http --lib actual_retained_runtime_survives_facade_cancellation_and_reuses_policy -- --ignored

# Fresh owned fixture and private native credentials; retained writer stays live.
clipboard-follower-acceptance:
    RUST_MIN_STACK=8388608 cargo test --locked --features development-http --lib actual_native_clipboard_reader_follows_retained_owner -- --ignored

# Fresh owned fixture; actual production capacity and native owner handoff.
capacity-owner-acceptance:
    cargo test --locked --features development-http --lib actual_capacity_refusal_survives_owner_handoff_without_original_rewrite -- --ignored

# Fresh owned fixture with the server's encoded-byte page budget.
large-page-acceptance:
    cargo test --locked --features development-http --lib actual_native_large_page_catchup_preserves_bounds_and_freshness -- --ignored

# Generated facts through real HTTP/PostgreSQL, then an offline SQLite reopen.
# Requires check-postgres.py --fixture-sync3 and NDS_FIXTURE_RECEIPT.
# Optimize the fixture workload while retaining the debug-only HTTP boundary.
catalog-acceptance:
    CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test --locked --features development-http --lib actual_1024_catalog_http_replay_and_offline_reopen -- --ignored --nocapture

# Linux fleet: real isolated credential services and production Rust clients.
# Precompile before starting a fresh --fixture-sync3 --fixture-seconds 3600 server.
fleet-acceptance:
    python3 scripts/fleet-acceptance.py --fixture "$NDS_FIXTURE_RECEIPT" --output "$NDS_FLEET_OUTPUT" --clients "${NDS_FLEET_CLIENTS:-32}"

# Compile gate only; real browser storage/identity acceptance is separate.
wasm-check:
    cargo clippy --locked --lib --features browser-bindings --target wasm32-unknown-unknown --jobs 4 -- -D warnings

browser-check:
    bun run check
    bun run check:generated

# The checks the former CI library ran from .github/nddev-ci.toml; CI calls them through
# `just test` on a pull request and `just verify` on dev.
test:
    cargo clippy --locked --all-targets --all-features --jobs 4 -- -D warnings
    cargo test --locked --all-features --jobs 4
    cargo test --locked --doc --jobs 4
    bun --version
    bun x biome format src
    bun run check
    bun x tsc --noEmit
    mkdir -p .nddev-reports
    bun test --reporter=junit --reporter-outfile=.nddev-reports/bun-test.xml

ci-extras:
    cargo audit --deny warnings
    cargo clippy --locked --lib --features browser-bindings --target wasm32-unknown-unknown -- -D warnings

ci-build:
    cargo build --locked --release --all-features --jobs 4

verify:
    just check
    just test
    just ci-extras
    just ci-build

# The same native configuration the former platform matrix exercised.
native-check:
    cargo fmt --check
    cargo clippy --locked --all-targets --all-features --jobs 4 -- -D warnings
    cargo test --locked --all-features --jobs 4

native-setup:
    if [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "${RUNNER_OS:-Linux}" = Linux ]; then sudo apt-get update -qq && sudo apt-get install -qq --no-install-recommends -y libsecret-1-dev; fi
    cargo fetch --locked

setup: native-setup
    bun install --frozen-lockfile --ignore-scripts
