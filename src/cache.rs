//! Concurrency-safe file cache with TTL and ETag support.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::brand::{APP_NAME, ENV_CACHE_DIR};
use crate::time::now_unix_secs;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEnvelope {
    stored_at_unix: i64,
    etag: Option<String>,
    body: String,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh(String),
    StaleWithEtag { etag: String, body: String },
    Miss,
}

#[derive(Debug, Clone)]
pub struct FileCache {
    dir: Option<PathBuf>,
    ttl_secs: u64,
    enabled: bool,
}

impl FileCache {
    pub fn new(enabled: bool, ttl_secs: u64) -> Self {
        let dir = if enabled { default_cache_dir() } else { None };
        Self {
            dir,
            ttl_secs,
            enabled,
        }
    }

    pub fn lookup(&self, key_material: &str) -> CacheLookup {
        if !self.enabled {
            return CacheLookup::Miss;
        }
        let Some(path) = self.entry_path(key_material) else {
            return CacheLookup::Miss;
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            return CacheLookup::Miss;
        };
        let Ok(env) = serde_json::from_str::<CacheEnvelope>(&raw) else {
            return CacheLookup::Miss;
        };

        let now = now_unix_secs();
        let age = now.saturating_sub(env.stored_at_unix);
        if self.ttl_secs > 0 && age >= 0 && (age as u64) < self.ttl_secs {
            return CacheLookup::Fresh(env.body);
        }
        if let Some(etag) = env.etag
            && !etag.is_empty()
        {
            return CacheLookup::StaleWithEtag {
                etag,
                body: env.body,
            };
        }
        CacheLookup::Miss
    }

    pub fn store(&self, key_material: &str, body: &str, etag: Option<String>) {
        if !self.enabled {
            return;
        }
        let Some(path) = self.entry_path(key_material) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let env = CacheEnvelope {
            stored_at_unix: now_unix_secs(),
            etag,
            body: body.to_string(),
        };
        let Ok(json) = serde_json::to_string(&env) else {
            return;
        };
        let _ = atomic_write_file(&path, json.as_bytes());
    }

    fn entry_path(&self, key_material: &str) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        let mut hasher = Sha256::new();
        hasher.update(key_material.as_bytes());
        let hex = format!("{:x}", hasher.finalize());
        Some(dir.join(format!("{hex}.json")))
    }
}

pub fn default_cache_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(ENV_CACHE_DIR) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::cache_dir().map(|d| d.join(APP_NAME))
}

/// Atomically writes `bytes` to `target` using a unique sibling temporary file
/// and rename. Retries briefly if another thread has the target open for reading
/// on Windows, and cleans up the temp file on failure.
pub fn atomic_write_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let raw_parent = target.parent().unwrap_or_else(|| Path::new("."));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    if parent != Path::new(".") {
        fs::create_dir_all(parent)?;
    }

    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    fs::write(&tmp_path, bytes)?;

    let mut last_err = None;
    for attempt in 0..6 {
        match fs::rename(&tmp_path, target) {
            Ok(()) => return Ok(()),
            Err(err) => {
                // On Windows NTFS, concurrent readers or AV scanners can briefly return
                // ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32).
                let retryable = err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(32);
                if retryable {
                    last_err = Some(err);
                    if attempt < 2 {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    continue;
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}
