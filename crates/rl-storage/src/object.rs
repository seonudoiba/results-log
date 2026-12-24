//! S3-compatible object storage (AWS S3, Cloudflare R2, MinIO, ...) via `object_store`.

use crate::{CachePolicy, Storage, check_path};
use object_store::path::Path;
use object_store::{Attribute, Attributes, ObjectStore, ObjectStoreExt, PutOptions};
use std::io;
use std::sync::Arc;

/// An object store bucket, optionally under a key prefix.
#[derive(Clone, Debug)]
pub struct ObjectStorage {
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl ObjectStorage {
    /// Wraps an existing store. `prefix` is prepended to every path (may be empty).
    pub fn new(store: Arc<dyn ObjectStore>, prefix: &str) -> Self {
        Self {
            store,
            prefix: prefix.trim_matches('/').to_string(),
        }
    }

    /// Builds an S3/R2 bucket from the environment (`AWS_ACCESS_KEY_ID`,
    /// `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT` for R2, `AWS_REGION`, ...).
    pub fn s3_from_env(bucket: &str, prefix: &str) -> io::Result<Self> {
        let s3 = object_store::aws::AmazonS3Builder::from_env()
            .with_bucket_name(bucket)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self::new(Arc::new(s3), prefix))
    }

    fn key(&self, path: &str) -> io::Result<Path> {
        check_path(path)?;
        Ok(if self.prefix.is_empty() {
            Path::from(path)
        } else {
            Path::from(format!("{}/{path}", self.prefix))
        })
    }
}

fn content_type(path: &str) -> &'static str {
    if path == "checkpoint" || path.ends_with("/checkpoint") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

impl Storage for ObjectStorage {
    async fn put(&self, path: &str, data: Vec<u8>, cache: CachePolicy) -> io::Result<()> {
        let key = self.key(path)?;
        let mut attributes = Attributes::new();
        attributes.insert(Attribute::CacheControl, cache.header().into());
        attributes.insert(Attribute::ContentType, content_type(path).into());
        let opts = PutOptions {
            attributes,
            ..Default::default()
        };
        self.store
            .put_opts(&key, data.into(), opts)
            .await
            .map_err(io::Error::other)?;
        Ok(())
    }

    async fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let key = self.key(path)?;
        match self.store.get(&key).await {
            Ok(r) => Ok(Some(r.bytes().await.map_err(io::Error::other)?.to_vec())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(io::Error::other(e)),
        }
    }
}
