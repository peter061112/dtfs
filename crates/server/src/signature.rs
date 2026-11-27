//! Verify ordinary SigV4 S3 requests. Streaming AWS payload signing is deliberately
//! rejected until its chained signature verifier is implemented.
use dtfs_core::{storage::digest, Error, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use time::{OffsetDateTime, PrimitiveDateTime};
fn error() -> Error {
    Error::new(libc::EACCES, "S3 signature invalid")
}
fn mac(key: &[u8], data: &str) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC arbitrary key");
    h.update(data.as_bytes());
    h.finalize().into_bytes().to_vec()
}
fn decode(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(error());
            }
            let h = std::str::from_utf8(&b[i + 1..i + 3]).map_err(|_| error())?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| error())?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}
fn encode(s: &[u8], slash: bool) -> String {
    let mut out = String::new();
    for &c in s {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) || (slash && c == b'/') {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}
pub fn access_key(headers: &BTreeMap<String, String>) -> Result<String> {
    let a = headers.get("authorization").ok_or_else(error)?;
    let fields = a.strip_prefix("AWS4-HMAC-SHA256 ").ok_or_else(error)?;
    let credential = fields
        .split(',')
        .find_map(|s| s.trim().strip_prefix("Credential="))
        .ok_or_else(error)?;
    Ok(credential.split('/').next().ok_or_else(error)?.to_owned())
}
pub fn verify(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    secret: &str,
) -> Result<()> {
    let auth = headers
        .get("authorization")
        .and_then(|s| s.strip_prefix("AWS4-HMAC-SHA256 "))
        .ok_or_else(error)?;
    let mut fields = BTreeMap::new();
    for part in auth.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or_else(error)?;
        if fields.insert(k, v).is_some() {
            return Err(error());
        }
    }
    let credential = fields.get("Credential").ok_or_else(error)?;
    let c: Vec<_> = credential.split('/').collect();
    if c.len() != 5 || c[3] != "s3" || c[4] != "aws4_request" {
        return Err(error());
    }
    let stamp = headers.get("x-amz-date").ok_or_else(error)?;
    let parsed = PrimitiveDateTime::parse(
        stamp,
        time::macros::format_description!("[year][month][day]T[hour][minute][second]Z"),
    )
    .map_err(|_| error())?
    .assume_utc();
    if (OffsetDateTime::now_utc() - parsed)
        .whole_seconds()
        .unsigned_abs()
        > 900
        || !stamp.starts_with(c[1])
    {
        return Err(error());
    }
    let payload = headers.get("x-amz-content-sha256").ok_or_else(error)?;
    if payload.starts_with("STREAMING-") {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            "streaming SigV4 payload is unsupported",
        ));
    }
    if payload != "UNSIGNED-PAYLOAD" && *payload != digest(body) {
        return Err(error());
    }
    let signed = fields.get("SignedHeaders").ok_or_else(error)?;
    let names: Vec<_> = signed.split(';').collect();
    if !names.contains(&"host")
        || !names.contains(&"x-amz-date")
        || names.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(error());
    }
    let mut canonical_headers = String::new();
    for name in names {
        if name.to_ascii_lowercase() != name {
            return Err(error());
        }
        let v = headers.get(name).ok_or_else(error)?;
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&v.split_whitespace().collect::<Vec<_>>().join(" "));
        canonical_headers.push('\n');
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = encode(&decode(path)?, true);
    let mut query_pairs = vec![];
    if !query.is_empty() {
        for part in query.split('&') {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            query_pairs.push((encode(&decode(k)?, false), encode(&decode(v)?, false)));
        }
    }
    query_pairs.sort();
    let canonical_query = query_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical =
        format!("{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed}\n{payload}");
    let scope = c[1..].join("/");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        digest(canonical.as_bytes())
    );
    let day = mac(format!("AWS4{secret}").as_bytes(), c[1]);
    let region = mac(&day, c[2]);
    let service = mac(&region, "s3");
    let key = mac(&service, "aws4_request");
    let mut h = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| error())?;
    h.update(to_sign.as_bytes());
    let signature = hex::decode(fields.get("Signature").ok_or_else(error)?).map_err(|_| error())?;
    h.verify_slice(&signature).map_err(|_| error())?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_percent_roundtrip() {
        assert_eq!(encode(&decode("a%20b%2Bc").unwrap(), false), "a%20b%2Bc");
        assert!(decode("%x").is_err());
    }
    #[test]
    fn auth_scheme_rejected() {
        assert!(access_key(&BTreeMap::from([(
            "authorization".into(),
            "Bearer abc".into()
        )]))
        .is_err());
    }
}
