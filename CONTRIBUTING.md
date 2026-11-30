# Contributing to `pdn-recover` & `sysopt`

Thank you for your interest in contributing! This repository is a Cargo workspace containing two crates:

- **`crates/pdn-recover`** — Forensic recovery, MS-NRBF repair, blend-mode extraction, and OpenRaster/PNG export for Paint.NET (`.pdn`) files.
- **`crates/sysopt`** — Reusable hardware auto-detection and adaptive execution optimization library (`sysopt` + `sysopt-probe` CLI) shared across our growing suite of tools.

## Development Setup

```bash
git clone https://github.com/t8ja/pdn-recover.git
cd pdn-recover
cargo test --workspace
```

## Code Quality Checks

Before opening a pull request, please ensure all checks pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Testing Against Corrupted `.pdn` Samples

- Use `pdn-recover --test-compat -o /tmp/compat` to synthesize a 3-layer test `.pdn` (`Normal`, `Multiply`, `Overlay`).
- Use `pdn-recover --benchmark` to verify throughput regressions on a 2048×2048 × 6-layer corrupted fixture.
- If you discover a real-world Paint.NET version whose NRBF schema fails to parse or synthesize, please include the output of `pdn-recover <file.pdn> --inspect --diag` (or a minimal blank `.pdn` from that version) in your issue or PR.

## Extending `sysopt`

When adding platform telemetry (macOS/Windows storage/cache/GPU backends, ARM/RISC-V SIMD tiers, or new `WorkloadKind` presets), always preserve graceful fallbacks so `sysopt` never panics or fails to build on minimal/virtualized hosts.
