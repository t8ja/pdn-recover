//! Path-aware storage topology detection (NVMe vs SATA SSD vs spinning HDD vs tmpfs).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Backing storage device classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageClass {
    Nvme,
    SataSsd,
    Hdd,
    Tmpfs,
    Network,
    Unknown,
}

impl StorageClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            StorageClass::Nvme => "NVMe SSD",
            StorageClass::SataSsd => "SATA/Flash SSD",
            StorageClass::Hdd => "Spinning HDD",
            StorageClass::Tmpfs => "RAM/tmpfs",
            StorageClass::Network => "Network FS",
            StorageClass::Unknown => "Unknown Storage",
        }
    }

    pub fn is_rotational(&self) -> bool {
        matches!(self, StorageClass::Hdd)
    }
}

/// Optimal I/O scheduling strategy for a storage target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IoStrategy {
    /// Strict single-file sequential I/O (prevents seek thrashing on spinning HDDs).
    Sequential,
    /// Moderate concurrent I/O suitable for SATA SSDs or shared buses.
    BoundedParallel,
    /// High-queue-depth parallel I/O suitable for NVMe SSDs and tmpfs.
    Parallel,
}

impl IoStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            IoStrategy::Sequential => "Sequential (seek-avoiding)",
            IoStrategy::BoundedParallel => "Bounded Parallel",
            IoStrategy::Parallel => "Full Parallel",
        }
    }
}

/// Detected storage characteristics for a given filesystem path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageProfile {
    pub probed_path: String,
    pub mount_point: String,
    pub fs_type: String,
    pub block_device: Option<String>,
    pub device_model: Option<String>,
    pub class: StorageClass,
    pub rotational: Option<bool>,
    pub queue_depth: Option<usize>,
    pub recommended_io: IoStrategy,
}

impl StorageProfile {
    /// Inspect the backing storage device for `path` (falls back to existing ancestor if `path` doesn't exist yet).
    pub fn detect_for_path(path: &Path) -> Self {
        let resolved = resolve_existing_ancestor(path);
        let probed_path = resolved.to_string_lossy().to_string();

        #[cfg(target_os = "linux")]
        {
            if let Some(profile) = detect_linux_storage(&resolved, &probed_path) {
                return profile;
            }
        }

        Self {
            probed_path,
            mount_point: "/".to_string(),
            fs_type: "unknown".to_string(),
            block_device: None,
            device_model: None,
            class: StorageClass::Unknown,
            rotational: None,
            queue_depth: None,
            recommended_io: IoStrategy::BoundedParallel,
        }
    }

    /// True if two profiles resolve to the exact same underlying physical block device.
    pub fn same_physical_device(&self, other: &Self) -> bool {
        match (&self.block_device, &other.block_device) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

fn resolve_existing_ancestor(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut cur = abs.as_path();
    loop {
        if cur.exists() {
            return cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => return PathBuf::from("/"),
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_storage(resolved: &Path, probed_path: &str) -> Option<StorageProfile> {
    use std::os::unix::fs::MetadataExt;

    let meta = fs::metadata(resolved).ok()?;
    let dev = meta.dev();
    let major = libc::major(dev);
    let minor = libc::minor(dev);

    // Match longest mount point in /proc/mounts
    let (mount_point, fs_type, mount_src) = find_mount_for_path(resolved)
        .unwrap_or_else(|| ("/".to_string(), "unknown".to_string(), String::new()));

    // Handle virtual / network filesystems early
    match fs_type.as_str() {
        "tmpfs" | "ramfs" | "shmem" => {
            return Some(StorageProfile {
                probed_path: probed_path.to_string(),
                mount_point,
                fs_type,
                block_device: None,
                device_model: Some("RAM tmpfs".to_string()),
                class: StorageClass::Tmpfs,
                rotational: Some(false),
                queue_depth: None,
                recommended_io: IoStrategy::Parallel,
            });
        }
        "nfs" | "nfs4" | "cifs" | "smb3" | "sshfs" | "fuse.sshfs" => {
            return Some(StorageProfile {
                probed_path: probed_path.to_string(),
                mount_point,
                fs_type,
                block_device: None,
                device_model: None,
                class: StorageClass::Network,
                rotational: None,
                queue_depth: None,
                recommended_io: IoStrategy::BoundedParallel,
            });
        }
        _ => {}
    }

    // Resolve parent block device via /sys/dev/block/<major>:<minor>
    let block_disk = resolve_sysfs_disk_name(major as u32, minor as u32)
        .or_else(|| disk_name_from_mount_source(&mount_src));

    let mut rotational: Option<bool> = None;
    let mut queue_depth: Option<usize> = None;
    let mut device_model: Option<String> = None;

    if let Some(ref disk) = block_disk {
        let sys_block = PathBuf::from("/sys/block").join(disk);
        if let Ok(rot) = fs::read_to_string(sys_block.join("queue/rotational")) {
            rotational = match rot.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            };
        }
        if let Ok(nr) = fs::read_to_string(sys_block.join("queue/nr_requests")) {
            queue_depth = nr.trim().parse::<usize>().ok();
        }
        if let Ok(model) = fs::read_to_string(sys_block.join("device/model")) {
            let trimmed = model.trim().to_string();
            if !trimmed.is_empty() {
                device_model = Some(trimmed);
            }
        }
    }

    let class = match (block_disk.as_deref(), rotational) {
        (Some(d), _) if d.starts_with("nvme") => StorageClass::Nvme,
        (_, Some(true)) => StorageClass::Hdd,
        (_, Some(false)) => StorageClass::SataSsd,
        _ => StorageClass::Unknown,
    };

    let recommended_io = match class {
        StorageClass::Hdd => IoStrategy::Sequential,
        StorageClass::Nvme | StorageClass::Tmpfs => IoStrategy::Parallel,
        StorageClass::SataSsd | StorageClass::Network | StorageClass::Unknown => {
            IoStrategy::BoundedParallel
        }
    };

    Some(StorageProfile {
        probed_path: probed_path.to_string(),
        mount_point,
        fs_type,
        block_device: block_disk,
        device_model,
        class,
        rotational,
        queue_depth,
        recommended_io,
    })
}

#[cfg(target_os = "linux")]
fn find_mount_for_path(path: &Path) -> Option<(String, String, String)> {
    let content = fs::read_to_string("/proc/mounts").ok()?;
    let path_str = path.to_string_lossy();
    let mut best: Option<(usize, String, String, String)> = None;
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let src = parts[0];
        let mnt = parts[1].replace("\\040", " ");
        let fstype = parts[2];
        let matches = if mnt == "/" {
            path_str.starts_with('/')
        } else {
            path_str == mnt || path_str.starts_with(&format!("{mnt}/"))
        };
        if matches {
            let len = mnt.len();
            if best.as_ref().map(|b| len > b.0).unwrap_or(true) {
                best = Some((len, mnt, fstype.to_string(), src.to_string()));
            }
        }
    }
    best.map(|(_, mnt, fs, src)| (mnt, fs, src))
}

#[cfg(target_os = "linux")]
fn resolve_sysfs_disk_name(major: u32, minor: u32) -> Option<String> {
    let dev_link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let target = fs::canonicalize(&dev_link).ok()?;
    // If this is a partition (has a `partition` file), parent directory is the whole disk.
    let disk_dir = if target.join("partition").exists() {
        target.parent()?
    } else {
        target.as_path()
    };
    let name = disk_dir.file_name()?.to_string_lossy().to_string();
    // Follow device-mapper / md / lvm slaves if present
    let slaves_dir = disk_dir.join("slaves");
    if let Ok(mut entries) = fs::read_dir(&slaves_dir) {
        if let Some(Ok(first_slave)) = entries.next() {
            let slave_name = first_slave.file_name().to_string_lossy().to_string();
            return Some(strip_partition_suffix(&slave_name));
        }
    }
    Some(name)
}

#[cfg(target_os = "linux")]
fn disk_name_from_mount_source(src: &str) -> Option<String> {
    let dev_name = src.strip_prefix("/dev/")?;
    Some(strip_partition_suffix(dev_name))
}

fn strip_partition_suffix(name: &str) -> String {
    // nvme0n1p3 -> nvme0n1, mmcblk0p1 -> mmcblk0, sda1 -> sda, vda2 -> vda
    if (name.starts_with("nvme") || name.starts_with("mmcblk")) && name.contains('p') {
        if let Some((base, part)) = name.rsplit_once('p') {
            if !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()) {
                return base.to_string();
            }
        }
    }
    name.trim_end_matches(|c: char| c.is_ascii_digit())
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_partition_suffix() {
        assert_eq!(strip_partition_suffix("nvme0n1p3"), "nvme0n1");
        assert_eq!(strip_partition_suffix("nvme0n1p12"), "nvme0n1");
        assert_eq!(strip_partition_suffix("sdb5"), "sdb");
        assert_eq!(strip_partition_suffix("sdd1"), "sdd");
        assert_eq!(strip_partition_suffix("mmcblk0p2"), "mmcblk0");
    }
}
