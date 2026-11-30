# `sysopt` — Reusable Adaptive Hardware Detection & Optimization Crate

`sysopt` is a lightweight, zero-bloat hardware introspection and execution planning library designed to be shared across all of our tools and apps as they multiply.

## What It Detects Automatically (Any Arbitrary System)
- **CPU Topology & Caches:** Physical vs. logical cores (SMT), CPU model, L1d/L2/L3 cache sizes.
- **Runtime SIMD Tier:** Automatically detects `AVX-512`, `AVX2+FMA`, `AVX2`, `SSE4.2`, `SSSE3`, `SSE2`, `ARM-NEON`, or `Scalar` — enabling portable binaries with full native SIMD dispatch.
- **Live Memory & Zram Pressure:** Inspects `MemAvailable`, swap usage, and active `zram` devices to calculate an OOM-safe working-set budget and exposes a thread-safe RAII `MemoryBudget` semaphore.
- **Path-Aware Storage Classification (NVMe vs. SATA SSD vs. Spinning HDD vs. tmpfs):** Resolves both input and output paths through `/proc/mounts` and `/sys/dev/block` to detect rotational HDDs vs. SSD/NVMe — automatically switching to seek-avoiding sequential file reads on spinning disks while keeping all CPU cores saturated, and enabling parallel multi-file I/O on NVMe/SSD/tmpfs.
- **Non-Invasive GPU & Live VRAM Contention Awareness:** Queries GPU VRAM usage without allocating a CUDA/Vulkan context, preventing apps from OOMing or starving co-resident GPU workloads (such as a running `llama-server`).

## Dropping `sysopt` Into Any Future Rust App

```toml
[dependencies]
sysopt = { path = "../sysopt" } # or git = "https://github.com/t8ja/pdn-recover"
```

```rust
use std::path::Path;
use sysopt::{MemoryBudget, OptimizationReport, PlanOverrides, WorkloadKind};

let opt = OptimizationReport::detect_and_plan(
    Path::new("/input/dir"),
    Path::new("/output/dir"),
    WorkloadKind::MixedPipeline,
    &PlanOverrides::default(),
);

let pool = rayon::ThreadPoolBuilder::new()
    .num_threads(opt.plan.compute_threads)
    .build()?;
let mem_guard = MemoryBudget::new(opt.plan.memory_budget_bytes);
```

## Using `sysopt` From Python / Go / Node / Shell

Run the standalone `sysopt-probe` binary with `--json`:

```bash
sysopt-probe --path /run/media/mrkli/starT --out ./out --workload mixed --json
```

---
*Co-authored by **t8ja** & **Neon**.*
