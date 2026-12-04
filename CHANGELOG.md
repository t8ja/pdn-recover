# Changelog

All notable changes to `pdn-recover` are documented here so the evolution from Python v1.0 to the native Rust + `sysopt` architecture is cleanly tracked.

## [Unreleased]

### Changed
- Extracted `crates/sysopt` into its own standalone repository at [`t8ja/sysopt`](https://github.com/t8ja/sysopt) and switched `pdn-recover` to depend on `t8ja/sysopt` (`v0.1.0`).

## [2.0.0] — Native Rust Rewrite + Reusable `sysopt` Engine
*Co-authored by **t8ja** & **Neon***

### Added
- **Reusable `crates/sysopt` crate & `sysopt-probe` CLI**:
  - Automatic hardware detection on any arbitrary system: physical/logical CPU cores, L1d/L2/L3 cache hierarchy, runtime SIMD tier (`AVX-512`, `AVX2+FMA`, `AVX2`, `SSE4.2`, `SSSE3`, `SSE2`, `ARM-NEON`, `Scalar`).
  - Live RAM, swap, and `zram` pressure detection with a thread-safe RAII `MemoryBudget` backpressure limiter to prevent OOM and zram thrashing on large multi-layer canvases.
  - Path-aware storage classification (`NVMe SSD`, `SATA SSD`, `Spinning HDD`, `tmpfs`, `Network FS`) via `/proc/mounts` and `/sys/dev/block` — automatically switches to seek-avoiding sequential file reads (`posix_fadvise`) on spinning HDDs while feeding all CPU workers, and enables parallel multi-file pipelining on NVMe/SSD/tmpfs.
  - Non-intrusive GPU and live VRAM contention probing (`nvidia-smi` / DRM sysfs) so co-resident AI/LLM stacks (such as `llama-server`) are never starved or OOMed.
  - Standalone `sysopt-probe --json` binary so non-Rust apps (Python, Go, Node, shell) can consume the same adaptive execution plan.
- **Native Rust `crates/pdn-recover`**:
  - Zero-dependency runtime binary (eliminates Python 3.10–3.12 + `numpy < 2` + `pypdn` constraint).
  - Dual-engine parallel chunk salvage: `libdeflater` SIMD GZip fast path directly into pre-allocated layer buffers + `flate2` streaming 2 KiB GZip & raw-Deflate fallback for exact bit-level corrupt-chunk salvage.
  - Runtime-dispatched SIMD in-place BGRA↔RGBA swizzling (`AVX2` `_mm256_shuffle_epi8`, `SSSE3`, `ARM-NEON`, scalar).
  - L2-cache-tiled Rayon parallel 14-mode Paint.NET compositor (eliminates the Python/NumPy full-canvas `float32` memory explosion).
  - SIMD `memchr::memmem` binary carving for `PDN3`/XML headers, MS-NRBF blend modes, and deferred `MemoryBlock` strips.
  - Built-in `--sysinfo [--json]` and `--benchmark` commands.
  - Native `build-native.sh` script (`RUSTFLAGS="-C target-cpu=native"`).

### Changed
- Eliminated the unnecessary disk round-trip temp-`.pdn` `pypdn` probe present in v1.0.0 by performing native multi-engine NRBF graph parsing + schema-agnostic layer inspection + SIMD raw binary carving directly in memory.
- Archived the original Python v1.0.0 implementation under `legacy/python/` (also tagged as `v1.0.0-python`).

## [1.0.0] — Initial Python Baseline (`v1.0.0-python`)
- Forensic recovery, triple-engine blend mode extraction, baked Paint.NET v3.5.11 MS-NRBF template, parallel chunk salvage, and OpenRaster `.ora` / PNG / JSON export in Python.
