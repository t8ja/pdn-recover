# Contributing to `pdn-recover`

Thank you for your interest in contributing! This repository hosts `crates/pdn-recover` — forensic recovery, MS-NRBF repair, blend-mode extraction, and OpenRaster/PNG export for Paint.NET (`.pdn`) files — powered by the standalone [`sysopt`](https://github.com/t8ja/sysopt) adaptive hardware optimization crate.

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

## Contributing to `sysopt`

The reusable hardware auto-detection and adaptive execution optimization engine (`sysopt` library and `sysopt-probe` CLI) now lives in its own repository at [https://github.com/t8ja/sysopt](https://github.com/t8ja/sysopt). Please open hardware telemetry and planner PRs or issues there.
