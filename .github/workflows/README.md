# GitHub Actions Workflows

This directory contains the CI/CD workflows for the `shamir_share` project.

## 📋 Workflow Overview

### 🛡️ `ci.yml`
**Purpose**: Enforces Rust correctness, `no_std`/Wasm/ARM embedded compatibility, MSRV (`1.88.0`), package exclusion hygiene (including excluding `verification/`), docs, security/license audits, and Miri UB checks (`finite_field` and `core_math` under `--no-default-features`)
- **Triggers**: `push` and `pull_request` to `main`

### ⚖️ `formal_verification.yml`
**Purpose**: Continuously verifies the Lean 4 formal proofs against the extracted core cryptography (`src/finite_field.rs` and `src/core_math.rs`)
- **Triggers**:
  - `push` to `main` and `pull_request` to `main` when any of `src/finite_field.rs`, `src/core_math.rs`, `Cargo.toml`, `Cargo.lock`, `verification/**`, `justfile`, or `.github/workflows/formal_verification.yml` changes
  - `workflow_dispatch` (manual trigger)
- **Jobs** (run in parallel on `ubuntu-latest` with `permissions: contents: read` and PR `cancel-in-progress: true`):
  1. **`aeneas-drift-check` (Extraction Drift Guard)**: Restores cached `aeneas`/`charon`/`charon-driver` binaries keyed on `AENEAS_REV` (or downloads the pinned prebuilt release / falls back to Nix + `hacl.cachix.org`), runs `just verify-extract`, deletes untracked `*_Template.lean` noise, and fails `git diff --exit-code` if `verification/lean/ShamirProofs/Generated/{Types,Funs}.lean` drifted from Rust source.
  2. **`lean-proofs` (Lean 4 Kernel & Axiom Gate)**: Installs `elan` matching `verification/lean/lean-toolchain`, caches `verification/lean/.lake` and `~/.elan` keyed on `hashFiles('verification/lean/lean-toolchain', 'verification/lean/lake-manifest.json')`, fetches prebuilt Mathlib `.olean` artifacts via `lake exe cache get`, and runs `just verify-lean` (zero `sorry`/`admit` scan, `lake build ShamirProofs`, and `AxiomCheck.lean` confirming only standard Lean axioms `propext`, `Classical.choice`, `Quot.sound` with zero `sorryAx`, `Lean.ofReduceBool`, or `Lean.trustCompiler`).

#### Updating `AENEAS_REV` (Bumping Aeneas)
When upgrading the pinned Aeneas version, keep the Rust extraction toolchain and Lean library revision synchronized:
1. Update the `rev` commit SHA in `verification/lean/lakefile.toml` (and align `verification/lean/lean-toolchain` with upstream Aeneas's `backends/lean/lean-toolchain` if changed).
2. Run `cd verification/lean && lake update aeneas` to refresh `verification/lean/lake-manifest.json`.
3. Update `AENEAS_REV` in `.github/workflows/formal_verification.yml` to the exact same full 40-character commit SHA.
4. Re-extract and verify locally with `just verify`, then commit the updated `lakefile.toml`, `lake-manifest.json`, `lean-toolchain` (if changed), generated Lean files, any adapted proofs, and `.github/workflows/formal_verification.yml`.

### 🔍 `pr_benchmark_check.yml`
**Purpose**: Prevents performance regressions in pull requests
- **Triggers**: On pull requests to `main` branch
- **Action**: Compares PR performance against base branch
- **Result**: Fails build if significant regression detected

### 📈 `main_benchmark_history.yml`
**Purpose**: Tracks long-term performance history
- **Triggers**: On pushes to `main` branch  
- **Action**: Updates performance history and generates reports
- **Result**: Creates visual performance charts on GitHub Pages

### 🚀 `publish.yml`
**Purpose**: Publishes releases to crates.io
- **Triggers**: On version tags
- **Action**: Builds and publishes the crate

## 🎯 Quick Start

1. **Enable GitHub Pages**: Go to repository Settings → Pages → Select `gh-pages` branch
2. **Merge a PR**: The regression check will run automatically
3. **Push to main**: History tracking will start building performance data
4. **View reports**: Visit `https://<username>.github.io/<repo-name>/dev/bench/`

## 📚 Documentation

For detailed setup and usage instructions, see:
- [CI Benchmark Setup Guide](../../.docs/CI_BENCHMARK_SETUP.md)

## 🛠️ Troubleshooting

- **Workflow failures**: Check the Actions tab for detailed logs
- **Permission issues**: Ensure repository has Actions enabled
- **Performance reports**: May take 1-2 pushes to `main` to appear

## 🔧 Customization

To modify benchmark behavior:
- Edit environment variables in the workflow files
- Adjust timeout values for longer/shorter runs
- Modify benchmark selection in the `cargo bench` commands