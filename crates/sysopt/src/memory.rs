//! Memory, swap, and zram pressure detection for OOM-safe execution planning.

use serde::{Deserialize, Serialize};
use std::fs;

/// Current host memory pressure level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressure {
    Low,
    Moderate,
    High,
    Critical,
}

impl MemoryPressure {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryPressure::Low => "Low",
            MemoryPressure::Moderate => "Moderate",
            MemoryPressure::High => "High",
            MemoryPressure::Critical => "Critical",
        }
    }
}

/// Detected RAM, swap, and zram state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProfile {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub has_zram: bool,
    pub pressure: MemoryPressure,
}

impl MemoryProfile {
    /// Detect current host memory and swap/zram status.
    pub fn detect() -> Self {
        let (total, avail, swap_total, swap_free) = read_meminfo().unwrap_or((
            8 * 1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
            0,
            0,
        ));
        let used = total.saturating_sub(avail);
        let swap_used = swap_total.saturating_sub(swap_free);
        let has_zram = detect_zram();

        let avail_ratio = if total > 0 {
            avail as f64 / total as f64
        } else {
            0.5
        };

        let pressure = if avail < 512 * 1024 * 1024 || avail_ratio < 0.08 {
            MemoryPressure::Critical
        } else if avail < 2 * 1024 * 1024 * 1024 || avail_ratio < 0.20 {
            MemoryPressure::High
        } else if avail_ratio < 0.40 || swap_used > 512 * 1024 * 1024 {
            MemoryPressure::Moderate
        } else {
            MemoryPressure::Low
        };

        Self {
            total_bytes: total,
            available_bytes: avail,
            used_bytes: used,
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_used,
            has_zram,
            pressure,
        }
    }

    /// Compute a safe working-set ceiling in bytes that avoids zram/swap thrashing.
    pub fn safe_working_set_budget(&self) -> u64 {
        let fraction = match self.pressure {
            MemoryPressure::Low => 0.60,
            MemoryPressure::Moderate => {
                if self.has_zram {
                    0.45
                } else {
                    0.50
                }
            }
            MemoryPressure::High => 0.30,
            MemoryPressure::Critical => 0.15,
        };
        let budget = (self.available_bytes as f64 * fraction) as u64;
        // Always leave at least a small floor for a single file unless critically low
        budget.max(128 * 1024 * 1024)
    }
}

fn read_meminfo() -> Option<(u64, u64, u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let content = fs::read_to_string("/proc/meminfo").ok()?;
        let mut total = 0u64;
        let mut avail = 0u64;
        let mut free = 0u64;
        let mut swap_total = 0u64;
        let mut swap_free = 0u64;

        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let key = match parts.next() {
                Some(k) => k,
                None => continue,
            };
            let val_kb = match parts.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(v) => v * 1024,
                None => continue,
            };
            match key {
                "MemTotal:" => total = val_kb,
                "MemAvailable:" => avail = val_kb,
                "MemFree:" => free = val_kb,
                "SwapTotal:" => swap_total = val_kb,
                "SwapFree:" => swap_free = val_kb,
                _ => {}
            }
        }
        if avail == 0 {
            avail = free;
        }
        if total > 0 {
            return Some((total, avail, swap_total, swap_free));
        }
    }
    None
}

fn detect_zram() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
            return swaps.lines().any(|l| l.contains("zram"));
        }
    }
    false
}
