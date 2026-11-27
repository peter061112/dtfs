//! Route content-addressed misses to staging peers. Metadata stays on the shared backend.
use dtfs_core::{
    model::CHUNK,
    storage::{digest, Backend, ConditionalPut, ObjectVersion, PutPrecondition},
    Error, Result,
};
use reqwest::{
    blocking::{Client, Response},
    header, StatusCode,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{io::Read, sync::Arc, time::Duration};

const GET_TIMEOUT: Duration = Duration::from_secs(1);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(22);
const CONTROL_LIMIT: u64 = 4096;

pub fn owner<'a>(hash: &str, endpoints: &'a [String]) -> Option<&'a str> {
    endpoints
        .iter()
        .max_by_key(|endpoint| {
            let mut digest = Sha256::new();
            digest.update(hash.as_bytes());
            digest.update([0]);
            digest.update(endpoint.as_bytes());
            let digest = digest.finalize();
            u64::from_be_bytes(digest[..8].try_into().expect("eight-byte digest prefix"))
        })
        .map(String::as_str)
}

fn chunk_hash(key: &str) -> Option<&str> {
    key.strip_prefix("chunks/").filter(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub fn wrap(
    base: Arc<dyn Backend>,
    endpoints: Vec<String>,
    token: String,
) -> Result<Arc<dyn Backend>> {
    if endpoints.is_empty() || token.is_empty() {
        return Err(Error::new(
            libc::EINVAL,
            "staged backend requires peers and a bearer",
        ));
    }
    let http = Client::builder()
        .connect_timeout(Duration::from_millis(250))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(16)
        .build()
        .map_err(|_| Error::new(libc::EIO, "staged backend HTTP client initialization"))?;
    Ok(Arc::new(StagedBackend {
        base,
        endpoints,
        token,
        http,
    }))
}

struct StagedBackend {
    base: Arc<dyn Backend>,
    endpoints: Vec<String>,
    token: String,
    http: Client,
}

impl StagedBackend {
    fn request(&self, hash: &str, path: &str, timeout: Duration, mime: &str) -> Result<Response> {
        let endpoint = owner(hash, &self.endpoints)
            .ok_or_else(|| Error::new(libc::EINVAL, "staged backend has no owner"))?;
        let response = self
            .http
            .post(format!("{endpoint}{path}"))
            .bearer_auth(&self.token)
            .timeout(timeout)
            .header(header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&json!({"hash":hash}))?)
            .send()
            .map_err(|error| {
                Error::new(
                    if error.is_timeout() {
                        libc::ETIMEDOUT
                    } else {
                        libc::EHOSTUNREACH
                    },
                    "staging peer request failed",
                )
            })?;
        let encoding_values = response.headers().get_all(header::CONTENT_ENCODING);
        let mut encodings = encoding_values.iter();
        if response.status() != StatusCode::OK
            || response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                != Some(mime)
            || encodings.next().is_some_and(|encoding| {
                encodings.next().is_some()
                    || !encoding
                        .to_str()
                        .is_ok_and(|value| value.eq_ignore_ascii_case("identity"))
            })
        {
            return Err(Error::new(libc::EPROTO, "invalid staging peer response"));
        }
        Ok(response)
    }

    fn read_peer(&self, hash: &str, max: usize) -> Result<Vec<u8>> {
        let mut response = self.request(
            hash,
            "/api/v1/peer-object",
            GET_TIMEOUT,
            "application/octet-stream",
        )?;
        let len = response
            .content_length()
            .filter(|len| *len <= max.min(CHUNK) as u64)
            .ok_or_else(|| Error::new(libc::EPROTO, "invalid staged object length"))?
            as usize;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| Error::new(libc::ENOMEM, "staged object allocation"))?;
        data.resize(len, 0);
        response.read_exact(&mut data)?;
        if digest(&data) != hash {
            return Err(Error::new(libc::EIO, "staged object checksum mismatch"));
        }
        Ok(data)
    }

    fn flush_peer(&self, hash: &str) -> Result<bool> {
        let response = self.request(
            hash,
            "/api/v1/peer-flush",
            FLUSH_TIMEOUT,
            "application/json",
        )?;
        let mut bytes = Vec::new();
        response.take(CONTROL_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CONTROL_LIMIT {
            return Err(Error::new(
                libc::EFBIG,
                "staging confirmation exceeds bound",
            ));
        }
        let value: Value = serde_json::from_slice(&bytes)?;
        Ok(value["ok"] == true && value["result"]["durable"] == true)
    }
}

impl Backend for StagedBackend {
    fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
        if let Some(hash) = chunk_hash(key) {
            if let Ok(bytes) = self.read_peer(hash, max) {
                return Ok(bytes);
            }
        }
        self.base.get(key, max)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.base.get_range(key, offset, len)
    }

    fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
        self.base.get_prefix(key, len)
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.base.put(key, data)
    }

    fn put_owned(&self, key: &str, data: Vec<u8>) -> Result<()> {
        self.base.put_owned(key, data)
    }

    fn put_content_addressed(&self, prefix: &str, data: Vec<u8>) -> Result<String> {
        self.base.put_content_addressed(prefix, data)
    }

    fn put_shared(&self, key: &str, data: Arc<Vec<u8>>) -> Result<()> {
        self.base.put_shared(key, data)
    }

    // Metadata stays on the shared backend, including its conditional-write
    // capability (durable-root publication fencing).
    fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
        self.base.get_versioned(key, max)
    }

    fn put_conditional(
        &self,
        key: &str,
        value: Vec<u8>,
        precondition: PutPrecondition<'_>,
    ) -> Result<ConditionalPut> {
        self.base.put_conditional(key, value, precondition)
    }

    fn append_metrics(&self, out: &mut String) {
        self.base.append_metrics(out);
    }

    fn name(&self) -> &str {
        self.base.name()
    }

    fn staged_writes(&self) -> bool {
        true
    }

    fn persist_staged(&self, key: &str) -> Result<bool> {
        let Some(hash) = chunk_hash(key) else {
            return Ok(false);
        };
        if self.flush_peer(hash).unwrap_or(false) {
            return Ok(true);
        }
        // A peer may be gone after successfully uploading the object. The
        // shared copy independently proves durability in that case.
        match self.base.get(key, CHUNK) {
            Ok(data) => Ok(digest(&data) == hash),
            Err(error) if matches!(error.code, libc::ENOENT | libc::EFBIG) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_client::{Client, Config};
    use std::sync::Mutex;

    #[test]
    fn staged_uploads_preserve_owned_and_shared_buffers() {
        #[derive(Default)]
        struct UploadBackend {
            owned: Mutex<Option<(String, Vec<u8>)>>,
            shared: Mutex<Option<(String, Arc<Vec<u8>>)>>,
        }

        impl Backend for UploadBackend {
            fn get(&self, _: &str, _: usize) -> Result<Vec<u8>> {
                panic!("upload must not read")
            }

            fn put(&self, _: &str, _: &[u8]) -> Result<()> {
                panic!("upload must reach its ownership-specific method")
            }

            fn put_owned(&self, key: &str, data: Vec<u8>) -> Result<()> {
                *self.owned.lock().unwrap() = Some((key.to_owned(), data));
                Ok(())
            }

            fn put_shared(&self, key: &str, data: Arc<Vec<u8>>) -> Result<()> {
                *self.shared.lock().unwrap() = Some((key.to_owned(), data));
                Ok(())
            }

            fn name(&self) -> &str {
                "upload-probe"
            }
        }

        let base = Arc::new(UploadBackend::default());
        let staged = wrap(
            base.clone(),
            vec!["http://127.0.0.1:1".into()],
            "test-bearer".into(),
        )
        .unwrap();
        let data = vec![0x4a; 4096];
        let buffer = data.as_ptr();
        staged.put_owned("metadata/checkpoint", data).unwrap();
        let (key, data) = base.owned.lock().unwrap().take().unwrap();
        assert_eq!(key, "metadata/checkpoint");
        assert_eq!(data.as_ptr(), buffer);
        assert_eq!(data, [0x4a; 4096]);

        let data = Arc::new(vec![0x52; CHUNK]);
        let key = format!("chunks/{}", digest(&data));
        staged.put_shared(&key, data.clone()).unwrap();
        let (received_key, received) = base.shared.lock().unwrap().take().unwrap();
        assert_eq!(received_key, key);
        assert!(Arc::ptr_eq(&data, &received));
    }

    #[test]
    fn stage_owner_matches_the_client_and_metadata_keys_are_excluded() {
        let endpoints = vec![
            "http://peer-a".into(),
            "http://peer-b".into(),
            "http://peer-c".into(),
        ];
        let client = Client::new(Config {
            endpoints: endpoints.clone(),
            ..Config::default()
        })
        .unwrap();
        for index in 0..64 {
            let hash = digest(&[index]);
            assert_eq!(
                owner(&hash, &endpoints),
                Some(endpoints[client.chunk_owner(&hash)].as_str())
            );
            assert_eq!(chunk_hash(&format!("chunks/{hash}")), Some(hash.as_str()));
        }
        assert_eq!(chunk_hash("metadata/current"), None);
        assert_eq!(chunk_hash("chunks/../current"), None);
    }
}
