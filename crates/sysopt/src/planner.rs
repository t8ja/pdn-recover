//! Workload-driven adaptive execution planner and thread-safe memory budget guard.

use crate::cpu::SimdTier;
use crate::memory::MemoryPressure;
use crate::storage::{IoStrategy, StorageClass};
use crate::SystemProfile;
use serde::{Deserialize, Serialize};
use std::sync::{Condvar, Mutex};

/// High-level workload profile describing how an application uses hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadKind {
    /// Deflate/gzip/zstd/image codec workloads with high per-chunk CPU parallelism (scales well across SMT).
    CompressionHeavy,
    /// Pixel/tensor/DSP kernels sensitive to L2/L3 cache bandwidth and SIMD width.
    ImageProcessing,
    /// Large sequential scans/carving dominated by storage throughput.
    StreamingIo,
    /// Heavy floating-point / branchless math best matched to physical cores.
    ComputeBound,
    /// Combined file I/O + parallel decompression + image compositing + encoding (e.g. `pdn-recover`).
    MixedPipeline,
}

/// Optional user overrides to pin specific execution parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanOverrides {
    pub threads: Option<usize>,
    pub io_strategy: Option<IoStrategy>,
    pub memory_budget_mb: Option<u64>,
    pub compression_level: Option<u32>,
}

/// GPU offload recommendation produced by the planner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GpuDecision {
    UseGpu {
        device_name: String,
        free_vram_mib: u64,
    },
    CpuOnly {
        reason: String,
    },
}

/// Concrete, ready-to-apply execution parameters derived from host telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub workload: WorkloadKind,
    pub compute_threads: usize,
    pub io_concurrency: usize,
    pub io_strategy: IoStrategy,
    pub same_device_io: bool,
    pub memory_budget_bytes: u64,
    pub stripe_bytes: usize,
    pub mmap_threshold_bytes: u64,
    pub simd_tier: SimdTier,
    pub compression_level: u32,
    pub gpu_decision: GpuDecision,
    pub rationale: Vec<String>,
}

impl ExecutionPlan {
    /// Synthesize an optimal execution plan for `profile`, `workload`, and optional `overrides`.
    pub fn build(
        profile: &SystemProfile,
        workload: WorkloadKind,
        overrides: &PlanOverrides,
    ) -> Self {
        let mut rationale = Vec::new();

        // 1. Worker thread sizing
        let auto_threads = match workload {
            WorkloadKind::CompressionHeavy | WorkloadKind::MixedPipeline => {
                // Independent deflate/inflate chunks scale strongly across SMT threads (e.g. 12 threads on Zen 2 6c/12t).
                // Leave 1 thread headroom only on high-core-count boxes under heavy memory pressure.
                if profile.memory.pressure == MemoryPressure::Critical
                    && profile.cpu.logical_cores > 2
                {
                    profile.cpu.physical_cores
                } else {
                    profile.cpu.logical_cores
                }
            }
            WorkloadKind::ComputeBound => profile.cpu.physical_cores,
            WorkloadKind::ImageProcessing => {
                if profile.cpu.has_smt && profile.cpu.logical_cores >= 8 {
                    profile
                        .cpu
                        .logical_cores
                        .saturating_sub(1)
                        .max(profile.cpu.physical_cores)
                } else {
                    profile.cpu.logical_cores
                }
            }
            WorkloadKind::StreamingIo => profile.cpu.physical_cores.clamp(1, 4),
        };
        let compute_threads = overrides.threads.unwrap_or(auto_threads).max(1);
        rationale.push(format!(
            "Compute pool: {} threads ({}c/{}t {}, SIMD: {})",
            compute_threads,
            profile.cpu.physical_cores,
            profile.cpu.logical_cores,
            profile.cpu.model_name,
            profile.cpu.simd_tier.as_str()
        ));

        // 2. Storage-aware I/O scheduling (input + output device aware!)
        let same_device_io = profile
            .input_storage
            .same_physical_device(&profile.output_storage);
        let base_io_strategy = if let Some(forced) = overrides.io_strategy {
            rationale.push(format!(
                "I/O strategy overridden by user: {}",
                forced.as_str()
            ));
            forced
        } else if profile.input_storage.class.is_rotational()
            || (same_device_io && profile.output_storage.class.is_rotational())
        {
            rationale.push(format!(
                "Detected spinning HDD ({:?} on {}) — enforcing sequential file reads with posix_fadvise to prevent head thrashing while feeding all {} CPU workers",
                profile.input_storage.device_model.as_deref().unwrap_or("HDD"),
                profile.input_storage.mount_point,
                compute_threads
            ));
            IoStrategy::Sequential
        } else if profile.output_storage.class.is_rotational() {
            rationale.push(format!(
                "Output path resides on spinning HDD ({}) — bounding concurrent file pipelines",
                profile.output_storage.mount_point
            ));
            IoStrategy::Sequential
        } else if matches!(
            profile.input_storage.class,
            StorageClass::Nvme | StorageClass::Tmpfs
        ) {
            rationale.push(format!(
                "Detected {} on {} — enabling parallel multi-file I/O pipeline",
                profile.input_storage.class.as_str(),
                profile.input_storage.mount_point
            ));
            IoStrategy::Parallel
        } else {
            rationale.push(format!(
                "Detected {} on {} — using bounded parallel file I/O",
                profile.input_storage.class.as_str(),
                profile.input_storage.mount_point
            ));
            IoStrategy::BoundedParallel
        };

        let io_concurrency = match base_io_strategy {
            IoStrategy::Sequential => 1,
            IoStrategy::BoundedParallel => (profile.cpu.physical_cores / 2).clamp(1, 3),
            IoStrategy::Parallel => profile.cpu.physical_cores.clamp(1, 6),
        };

        // 3. Memory budget (protects against OOM & zram swap thrashing)
        let auto_budget = profile.memory.safe_working_set_budget();
        let memory_budget_bytes = overrides
            .memory_budget_mb
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .unwrap_or(auto_budget);
        rationale.push(format!(
            "Memory budget: {:.2} GiB (avail {:.2}/{:.2} GiB, pressure: {}{})",
            memory_budget_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            profile.memory.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            profile.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            profile.memory.pressure.as_str(),
            if profile.memory.has_zram {
                ", zram active"
            } else {
                ""
            }
        ));

        // 4. L2-cache-friendly stripe sizing for pixel/buffer tiling
        let l2 = profile.cpu.l2_cache_bytes.unwrap_or(512 * 1024);
        // Keep ~1/4 of L2 cache hot per worker thread for src + dst scanlines
        let stripe_bytes = (l2 / 4).clamp(64 * 1024, 512 * 1024);

        // 5. Adaptive compression level (libdeflate level 6 matches/beats zlib-9 speed & ratio)
        let compression_level = overrides
            .compression_level
            .unwrap_or(match workload {
                WorkloadKind::CompressionHeavy | WorkloadKind::MixedPipeline => 6,
                _ => 4,
            })
            .clamp(1, 12);

        // 6. GPU offload policy (never starve co-resident LLM/compute servers)
        let gpu_decision = if profile.gpu.offload_recommended {
            if let Some(dev) = profile.gpu.devices.first() {
                GpuDecision::UseGpu {
                    device_name: dev.name.clone(),
                    free_vram_mib: dev.vram_free_mib.unwrap_or(0),
                }
            } else {
                GpuDecision::CpuOnly {
                    reason: profile.gpu.offload_reason.clone(),
                }
            }
        } else {
            GpuDecision::CpuOnly {
                reason: profile.gpu.offload_reason.clone(),
            }
        };
        rationale.push(format!("GPU policy: {}", profile.gpu.offload_reason));

        Self {
            workload,
            compute_threads,
            io_concurrency,
            io_strategy: base_io_strategy,
            same_device_io,
            memory_budget_bytes,
            stripe_bytes,
            mmap_threshold_bytes: 256 * 1024,
            simd_tier: profile.cpu.simd_tier,
            compression_level,
            gpu_decision,
            rationale,
        }
    }

    /// Compute optimal row count per parallel compositing stripe for a given image width (RGBA8 = 4B/px).
    pub fn optimal_stripe_rows(&self, width: usize) -> usize {
        let row_bytes = width.saturating_mul(4).max(1);
        (self.stripe_bytes / row_bytes).clamp(4, 128)
    }
}

/// Thread-safe RAII working-set memory limiter so concurrent pipelines never exceed `memory_budget_bytes`.
///
/// Guarantees forward progress: if a single item is larger than the total budget, it still runs
/// exclusively once all other in-flight items finish.
pub struct MemoryBudget {
    budget: u64,
    state: Mutex<u64>,
    cvar: Condvar,
}

pub struct MemoryPermit<'a> {
    parent: &'a MemoryBudget,
    reserved: u64,
}

impl Drop for MemoryPermit<'_> {
    fn drop(&mut self) {
        let mut used = self.parent.state.lock().unwrap();
        *used = used.saturating_sub(self.reserved);
        self.parent.cvar.notify_all();
    }
}

impl MemoryBudget {
    pub fn new(budget_bytes: u64) -> Self {
        Self {
            budget: budget_bytes.max(64 * 1024 * 1024),
            state: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    /// Block until `bytes` can be safely reserved (or exclusively if `bytes > budget`).
    pub fn acquire(&self, bytes: u64) -> MemoryPermit<'_> {
        let req = bytes.max(1);
        let mut used = self.state.lock().unwrap();
        while *used > 0 && used.saturating_add(req) > self.budget {
            used = self.cvar.wait(used).unwrap();
        }
        *used = used.saturating_add(req);
        MemoryPermit {
            parent: self,
            reserved: req,
        }
    }
}
