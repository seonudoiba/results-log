//! Read-only access to a log's public files over HTTP(S), for monitors and followers.

use crate::{CachePolicy, Storage, check_path};
use std::io;
use std::time::Duration;

#[derive(Clone)]
pub struct HttpStorage {
    base: String,
    client: reqwest::Client,
}

impl HttpStorage {
    /// `base` is the URL the log's `checkpoint` and `tile/` live under.
    pub fn new(base: &str, timeout: Duration) -> io::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            client,
        })
    }
}

impl Storage for HttpStorage {
    async fn put(&self, path: &str, _data: Vec<u8>, _cache: CachePolicy) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{path}: HTTP storage is read-only"),
        ))
    }

    async fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        check_path(path)?;
        let url = format!("{}/{path}", self.base);
        let r = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| io::Error::other(format!("{url}: {e}")))?;
        match r.status().as_u16() {
            200 => Ok(Some(
                r.bytes()
                    .await
                    .map_err(|e| io::Error::other(format!("{url}: {e}")))?
                    .to_vec(),
            )),
            404 => Ok(None),
            s => Err(io::Error::other(format!("{url}: HTTP {s}"))),
        }
    }
}

/// A log's public files, either in a local directory (`file:///path` or a plain path) or over
/// HTTP(S): what a monitor or verifier tool is pointed at.
#[derive(Clone)]
pub enum PublicFiles {
    Fs(crate::FsStorage),
    Http(HttpStorage),
}

impl PublicFiles {
    pub fn open(location: &str, timeout: Duration) -> io::Result<Self> {
        if location.starts_with("http://") || location.starts_with("https://") {
            return HttpStorage::new(location, timeout).map(Self::Http);
        }
        let p = location.strip_prefix("file://").unwrap_or(location);
        Ok(Self::Fs(crate::FsStorage::new(p)))
    }
}

impl Storage for PublicFiles {
    async fn put(&self, path: &str, data: Vec<u8>, cache: CachePolicy) -> io::Result<()> {
        match self {
            Self::Fs(s) => s.put(path, data, cache).await,
            Self::Http(s) => s.put(path, data, cache).await,
        }
    }

    async fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Fs(s) => s.get(path).await,
            Self::Http(s) => s.get(path).await,
        }
    }
}
