# pdn-recover

[![CI](https://github.com/t8ja/pdn-recover/actions/workflows/ci.yml/badge.svg)](https://github.com/t8ja/pdn-recover/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](Cargo.toml)

High-performance forensic recovery and binary repair tool for corrupted **Paint.NET (`.pdn`)** files — written in **Rust** and powered by **`sysopt`**, a reusable adaptive hardware detection & optimization engine.

`pdn-recover` repairs broken `PDN3` / XML headers, reconstructs damaged `.NET BinaryFormatter` (MS-NRBF) metadata graphs, carves and salvages truncated or CRC-damaged per-layer GZip pixel strips in parallel, and preserves layer names, opacity, visibility, and all **14 Paint.NET blend modes**.

---

## Highlights & Performance

Measured head-to-head on a corrupted **2048×2048 × 6-layer `.pdn`** (96 MiB raw RGBA, 9.17 MiB compressed, broken header length prefix + truncated tail) on a 2-vCPU VM (scales further on 6c/12t+ desktop CPUs):

| Mode | Legacy Python v1.0.0 | Rust v2.0.0 | Speedup |
| :--- | ---: | ---: | ---: |
| `--pdn-only` | 13,240.9 ms | **684.3 ms** | **19.35×** |
| `--output-mode all` (`.pdn`, `.ora`, PNGs, JSON) | 39,386.6 ms | **1,486.9 ms** | **26.49×** |

### Architecture

```text
Corrupted .pdn ──▶ memmap2 + posix_fadvise ──▶ PDN3 / XML Carver & Thumbnail Extractor
                                                        │
                        ┌───────────────────────────────┴───────────────────────────────┐
                        ▼                                                               ▼
        Multi-Engine NRBF & Blend Recovery                             Dual-Engine Parallel Chunk Salvage
        • Engine A: Fault-tolerant MS-NRBF graph parser                • Fast path: libdeflater SIMD GZip
        • Engine B: Schema-agnostic BitmapLayer fallback               • Salvage path: flate2 2 KiB streaming
        • Engine C: SIMD memmem raw binary carver                        + raw-Deflate fallback (stride-safe)
                        │                                              • In-place AVX2/SSSE3/NEON BGRA↔RGBA
                        └───────────────────────────────┬───────────────────────────────┘
                                                        ▼
                                     L2-Cache-Tiled 14-Mode Rayon Compositor
                                                        │
                        ┌───────────────────────────────┴───────────────────────────────┐
                        ▼                                                               ▼
         Synthesized Paint.NET .pdn (self-audited)                 Full Bundle: .ora, layer PNGs, composite, JSON
```

### Key Features
- **Zero External Assets or Runtime Dependencies:** Single native ~1.7 MiB binary with an embedded, pixel-free Paint.NET v3.5.11 MS-NRBF schema (natively opened by Paint.NET 3.5.11, 4.x, and 5.x). Eliminates the legacy Python 3.10–3.12 + `numpy < 2` + `pypdn` constraint.
- **All 14 Paint.NET Blend Modes:** `Normal`, `Multiply`, `Additive`, `ColorBurn`, `ColorDodge`, `Reflect`, `Glow`, `Overlay`, `Difference`, `Negation`, `Lighten`, `Darken`, `Screen`, `Xor`.
- **Dual-Engine Parallel Chunk Salvage:** Uses `libdeflater` (AVX2/PCLMULQDQ) directly into pre-allocated layer buffers for intact strips and falls back to streaming `flate2` GZip & raw-Deflate salvage up to the exact corrupted bit without shifting scanline stride.
- **Adaptive Hardware Optimization ([`sysopt`](https://github.com/t8ja/sysopt)):** Automatically detects CPU physical/logical cores, L1/L2/L3 caches, runtime SIMD tier (`AVX-512` / `AVX2+FMA` / `SSSE3` / `NEON`), live RAM & `zram` pressure, path-specific storage media (**NVMe vs. SATA SSD vs. spinning HDD vs. tmpfs**), and **live GPU VRAM occupancy** (so co-resident AI/LLM workloads like `llama-server` are never starved).

---

## Building

Requires a Rust toolchain (`rustup` / `cargo`).

### Option A: Auto-tuned native CPU build (Recommended)
Compiles with `-C target-cpu=native` to unlock full local ISA instructions (e.g., Zen 2 AVX2+FMA+BMI2, AVX-512, or ARM NEON):
```bash
git clone https://github.com/t8ja/pdn-recover.git
cd pdn-recover
./build-native.sh
```

### Option B: Portable release build (runtime SIMD dispatch)
```bash
cargo build --release --workspace
```

The binary is written to `target/release/pdn-recover`.

---

## Usage

### Inspect auto-detected hardware & adaptive execution plan
```bash
pdn-recover --sysinfo
pdn-recover --sysinfo --json
```

### Repair a single corrupted `.pdn` file (exports all formats)
```bash
pdn-recover broken.pdn -o ./recovered
```
Outputs inside `./recovered/broken_recovered/`:
- `broken_repaired.pdn` — native repaired Paint.NET project with exact blend modes (self-audited)
- `broken_layered.ora` — OpenRaster layered archive for Pinta, Krita, and GIMP
- `broken_composite.png` — flattened preview image
- `layer_XX_<name>_<blend>.png` — individual lossless PNG layers
- `broken_thumbnail.png` — carved XML preview thumbnail (if intact)
- `broken_layers_metadata.json` — per-layer recovery, chunk, and blend-mode audit

### Batch-repair a directory tree (separate output folder)
```bash
pdn-recover ./corrupted_folder/ --pdn-only -o ./repaired_pdns
```
`sysopt` automatically checks whether input and output directories sit on a **spinning HDD** (using seek-avoiding sequential file reads + `posix_fadvise` while saturating all CPU cores) or an **NVMe/SSD** (pipelining multiple files concurrently within a safe `MemoryBudget`).

### Repair a directory tree in place (optional `_repaired` suffix)
`pdn-recover` recursively walks the entire directory tree (use `--no-recursive` to restrict to the top level). With `--in-place`, each `.pdn` is repaired directly inside its own subdirectory (defaults to `.pdn`-only output; add `--output-mode all` to also export `.ora`/PNGs/JSON alongside each file):

```bash
# Non-destructive in-place repair: writes <name>_repaired.pdn next to every .pdn in the tree
pdn-recover ./corrupted_tree/ --in-place

# Overwrite in place WITHOUT the "_repaired" suffix (writes to a temp file, self-audits, then atomically replaces each original)
pdn-recover ./corrupted_tree/ --in-place --no-suffix

# In-place repair with a custom suffix (writes <name>_fixed.pdn)
pdn-recover ./corrupted_tree/ --in-place --suffix _fixed
```
> **Safety guarantee:** When replacing files without a suffix (`--in-place --no-suffix`), `pdn-recover` writes to a hidden sibling `.tmp` file, runs full NRBF readback self-audit verification, closes the input mapping, and only then atomically renames the repaired file over the original. If a file is unrecoverable or fails self-audit, the original file is preserved untouched and the temporary file is removed.

### Inspect & audit blend modes without writing files
```bash
pdn-recover broken.pdn --inspect --diag
```

### Run built-in synthetic throughput benchmark
```bash
pdn-recover --benchmark
```

### Optional reference schemas & manual overrides
```bash
# Clone a specific Paint.NET version's NRBF schema from one healthy blank .pdn
pdn-recover broken.pdn --ref blank_reference.pdn -o ./recovered

# Generate a 3-layer compatibility test file (Normal, Multiply, Overlay)
pdn-recover --test-compat -o ./compat_check

# Override auto-tuned parameters manually
pdn-recover ./folder --pdn-only --threads 8 --io-mode sequential --memory-budget-mb 4096
```

---

## Reusing `sysopt` Across Other Apps

The hardware auto-detection and optimization engine now lives in its own standalone repository at [`t8ja/sysopt`](https://github.com/t8ja/sysopt):

- **Rust apps:** Add `sysopt = { git = "https://github.com/t8ja/sysopt" }` and call `OptimizationReport::detect_and_plan(...)` + `MemoryBudget::new(...)`.
- **Python / Go / Node / Shell apps:** Install or download `sysopt-probe` from [`t8ja/sysopt`](https://github.com/t8ja/sysopt) and run `sysopt-probe --path <input_dir> --out <output_dir> --json` to retrieve the exact same hardware profile and tuning plan as JSON.

---

## Notes & Limitations
- **`.ora` vs. `.pdn` blending:** OpenRaster 0.0.3 does not support Paint.NET's 4 exclusive blend modes (`Reflect`, `Glow`, `Negation`, `Xor`) and uses SVG alpha compositing rules, so `.ora` previews may differ visually from Paint.NET. Open `*_repaired.pdn` directly in Paint.NET for identical rendering.
- **Unrecoverable pixel regions:** Missing or zeroed GZip strips are padded with transparent pixels so the rest of the canvas remains intact and editable.

---

## Evolution & Legacy Python Baseline

The original Python v1.0.0 implementation is preserved both on git tag [`v1.0.0-python`](https://github.com/t8ja/pdn-recover/releases/tag/v1.0.0-python) and under [`legacy/python/`](legacy/python/) for reference and side-by-side benchmarking. See [`CHANGELOG.md`](CHANGELOG.md) for full evolution history.

## Development & Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and responsible disclosure guidelines.

## Credits & License

Co-authored by **t8ja** & **Neon** — see [AUTHORS.md](AUTHORS.md).

[MIT License](LICENSE). *Paint.NET is a trademark of dotPDN LLC; this project is an independent open-source recovery utility.*
