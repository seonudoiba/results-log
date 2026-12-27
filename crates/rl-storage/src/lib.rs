//! Storage backends for the public log files (tiles, entry bundles, checkpoint).
//!
//! * [`FsStorage`]: a local directory, with atomic writes (write to a temporary file, fsync,
//!   rename). Suitable for a single host behind a static file server or CDN.
//! * [`MemStorage`]: in memory, with optional fault injection, for tests.
//! * `HttpStorage` (feature `http`): a log's public files over HTTP(S), read-only.
//! * `ObjectStorage` (feature `object_store`): S3, Cloudflare R2 and other S3-compatible stores.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
pub use http::{HttpStorage, PublicFiles};
#[cfg(feature = "object_store")]
mod object;
#[cfg(feature = "object_store")]
pub use object::ObjectStorage;

/// How long clients and CDNs may cache a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachePolicy {
    /// Full tiles and bundles: never change. `public, max-age=31536000, immutable`.
    Immutable,
    /// Checkpoint and partial tiles: `public, max-age=5`.
    Short,
}

impl CachePolicy {
    pub fn header(&self) -> &'static str {
        match self {
            CachePolicy::Immutable => "public, max-age=31536000, immutable",
            CachePolicy::Short => "public, max-age=5",
        }
    }
}

/// A store of public log files, addressed by relative paths like `tile/0/000`.
pub trait Storage: Send + Sync + 'static {
    /// Writes `data` at `path`. Once this returns `Ok`, the write is durable.
    fn put(
        &self,
        path: &str,
        data: Vec<u8>,
        cache: CachePolicy,
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Reads `path`, or `None` if it does not exist.
    fn get(&self, path: &str) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send;
}

impl<S: Storage> Storage for Arc<S> {
    fn put(
        &self,
        path: &str,
        data: Vec<u8>,
        cache: CachePolicy,
    ) -> impl Future<Output = io::Result<()>> + Send {
        (**self).put(path, data, cache)
    }
    fn get(&self, path: &str) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send {
        (**self).get(path)
    }
}

/// Rejects absolute paths, `..` and other path tricks.
pub fn check_path(path: &str) -> io::Result<()> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad storage path {path:?}"),
        )
    };
    if path.is_empty() || path.contains('\\') || path.starts_with('/') || path.contains("//") {
        return Err(bad());
    }
    for c in Path::new(path).components() {
        if !matches!(c, Component::Normal(_)) {
            return Err(bad());
        }
    }
    Ok(())
}

/// A local directory.
#[derive(Clone, Debug)]
pub struct FsStorage {
    root: PathBuf,
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FsStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn full(&self, path: &str) -> io::Result<PathBuf> {
        check_path(path)?;
        Ok(self.root.join(path))
    }
}

impl Storage for FsStorage {
    async fn put(&self, path: &str, data: Vec<u8>, _cache: CachePolicy) -> io::Result<()> {
        let full = self.full(path)?;
        let dir = full
            .parent()
            .expect("joined path has a parent")
            .to_path_buf();
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&dir)?;
            let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp = dir.join(format!(".tmp-{}-{n}", std::process::id()));
            {
                use std::io::Write;
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(&data)?;
                f.sync_all()?;
            }
            let r = std::fs::rename(&tmp, &full);
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            r?;
            // Make the rename durable (not supported on Windows; ignore there).
            #[cfg(unix)]
            std::fs::File::open(&dir)?.sync_all()?;
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let full = self.full(path)?;
        match tokio::fs::read(&full).await {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// In-memory storage for tests, with fault injection.
#[derive(Debug, Default)]
pub struct MemStorage {
    files: Mutex<BTreeMap<String, (Vec<u8>, CachePolicy)>>,
    /// Number of successful puts remaining before puts start failing; `u64::MAX` = never.
    fail_after: AtomicU64,
    puts: AtomicU64,
}

impl MemStorage {
    pub fn new() -> Self {
        Self {
            fail_after: AtomicU64::new(u64::MAX),
            ..Default::default()
        }
    }

    /// Makes every put after the next `n` fail, until [`MemStorage::heal`].
    pub fn fail_after(&self, n: u64) {
        self.fail_after.store(n, Ordering::SeqCst);
    }

    pub fn heal(&self) {
        self.fail_after.store(u64::MAX, Ordering::SeqCst);
    }

    /// Total successful puts so far.
    pub fn put_count(&self) -> u64 {
        self.puts.load(Ordering::SeqCst)
    }

    pub fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        self.files
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.0.clone()))
            .collect()
    }

    pub fn cache_policy(&self, path: &str) -> Option<CachePolicy> {
        self.files.lock().unwrap().get(path).map(|v| v.1)
    }
}

impl Storage for MemStorage {
    async fn put(&self, path: &str, data: Vec<u8>, cache: CachePolicy) -> io::Result<()> {
        check_path(path)?;
        let left = self.fail_after.load(Ordering::SeqCst);
        if left == 0 {
            return Err(io::Error::other("injected storage failure"));
        }
        if left != u64::MAX {
            self.fail_after.store(left - 1, Ordering::SeqCst);
        }
        self.files
            .lock()
            .unwrap()
            .insert(path.into(), (data, cache));
        self.puts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        check_path(path)?;
        Ok(self.files.lock().unwrap().get(path).map(|v| v.0.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        for ok in ["checkpoint", "tile/0/000", "tile/entries/x001/002.p/7"] {
            check_path(ok).unwrap();
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "tile/../../x",
            "a//b",
            "a\\b",
            "./a",
            "C:/x",
        ] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn fs_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rl-storage-test-{}", std::process::id()));
        let s = FsStorage::new(&dir);
        assert_eq!(s.get("tile/0/000").await.unwrap(), None);
        s.put("tile/0/000", vec![1, 2, 3], CachePolicy::Immutable)
            .await
            .unwrap();
        s.put("tile/0/000", vec![4], CachePolicy::Immutable)
            .await
            .unwrap();
        assert_eq!(s.get("tile/0/000").await.unwrap(), Some(vec![4]));
        let leftovers: Vec<_> = std::fs::read_dir(dir.join("tile/0"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn mem_fault_injection() {
        let s = MemStorage::new();
        s.fail_after(1);
        s.put("a", vec![], CachePolicy::Short).await.unwrap();
        assert!(s.put("b", vec![], CachePolicy::Short).await.is_err());
        s.heal();
        s.put("b", vec![], CachePolicy::Short).await.unwrap();
        assert_eq!(s.put_count(), 2);
    }
}
