# pdn-recover

High-performance forensic recovery and binary repair tool for corrupted **Paint.NET (`.pdn`)** files — rewritten in **Rust** and powered by **`sysopt`**, a reusable adaptive hardware detection & optimization engine.

`pdn-recover` fixes broken `PDN3` / XML headers, reconstructs damaged `.NET BinaryFormatter` (MS-NRBF) metadata graphs, carves and salvages truncated or CRC-damaged per-layer GZip pixel strips in parallel, and preserves layer names, opacity, visibility, and all **14 Paint.NET blend modes**.

---

## Why Rust + `sysopt`?

Designed for peak efficiency both on mixed-storage multi-core workstations (such as an AMD Ryzen 5 3600 Zen 2 with NVMe + SATA SSD + spinning HDDs, zram swap, and a GPU occupied by co-resident AI workloads like `llama-server`) **and on any arbitrary system**:

- **Zero Runtime Dependencies:** Single native binary — eliminates the legacy Python 3.10–3.12 + `numpy < 2` + `pypdn` constraint.
- **Dual-Engine Parallel Chunk Salvage:** Uses `libdeflater` (SIMD AVX2/PCLMULQDQ) directly into pre-allocated layer buffers for intact strips, seamlessly falling back to streaming `flate2` GZip & raw-Deflate salvage up to the exact corrupted bit without shifting scanline stride.
- **Runtime-Dispatched SIMD Kernels:** In-place BGRA↔RGBA swizzling via **AVX2** (`_mm256_shuffle_epi8`), **SSSE3**, or **ARM NEON**, plus SIMD `memchr::memmem` binary carving.
- **L2-Cache-Tiled Parallel 14-Mode Compositor:** Streams L2-cache-hot row stripes across Rayon workers instead of allocating full-canvas `float32` buffers (dramatically reducing peak RAM on 4K/8K multi-layer canvases).
- **Zero-Disk-I/O Multi-Engine Blend Recovery:** Combines fault-tolerant MS-NRBF graph traversal, schema-agnostic layer inspection, and SIMD raw binary carving directly in memory.
- **Reusable `sysopt` Engine (`crates/sysopt`):** Automatically detects CPU topology, cache hierarchy, SIMD tier, live RAM/zram pressure, path-specific storage media (**NVMe vs. SATA SSD vs. spinning HDD vs. tmpfs**), and **live GPU VRAM occupancy** — tuning thread counts, sequential vs. parallel I/O scheduling, and an OOM-safe working-set `MemoryBudget`.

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

Binaries are written to `target/release/pdn-recover` and `target/release/sysopt-probe`.

---

## Usage

### Inspect auto-detected hardware & optimization plan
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

### Batch-repair a directory (repaired `.pdn` files only)
```bash
pdn-recover ./corrupted_folder/ --pdn-only -o ./repaired_pdns
```
`sysopt` automatically checks whether `./corrupted_folder/` and `./repaired_pdns` sit on a **spinning HDD** (using seek-avoiding sequential file reads + `posix_fadvise` while saturating all CPU cores) or an **NVMe/SSD** (pipelining multiple files concurrently within a safe RAM budget).

### Inspect & audit blend modes without writing files
```bash
pdn-recover broken.pdn --inspect --diag
```

### Run built-in synthetic throughput benchmark
```bash
pdn-recover --benchmark
```

### Optional overrides & reference schemas
```bash
# Clone a specific Paint.NET version's NRBF schema from one healthy blank .pdn
pdn-recover broken.pdn --ref blank_reference.pdn -o ./recovered

# Generate a 3-layer compatibility test file (Normal, Multiply, Overlay)
pdn-recover --test-compat -o ./compat_check

# Override auto-tuned parameters manually if desired
pdn-recover ./folder --pdn-only --threads 8 --io-mode sequential --memory-budget-mb 4096
```

---

## Reusing `sysopt` Across Your Other Apps

The hardware auto-detection and optimization engine lives in its own standalone crate at [`crates/sysopt`](crates/sysopt/README.md):

- **Rust apps:** Add `sysopt` as a Cargo dependency and call `OptimizationReport::detect_and_plan(...)` + `MemoryBudget::new(...)`.
- **Python / Go / Node / Shell apps:** Invoke `sysopt-probe --path <input_dir> --out <output_dir> --json` to retrieve the exact same hardware profile and tuning plan as JSON.

---

## Evolution & Legacy Python Baseline

The original Python v1.0.0 implementation is preserved both on git tag [`v1.0.0-python`](../../tags) and under [`legacy/python/`](legacy/python/) for reference and side-by-side benchmarking. See [`CHANGELOG.md`](CHANGELOG.md) for full history.

## Development & Tests

```bash
cargo test --workspace
```

## Credits & License

Co-authored by **t8ja** & **Neon**.

MIT License. *Paint.NET is a trademark of dotPDN LLC; this project is an independent open-source recovery utility.*
