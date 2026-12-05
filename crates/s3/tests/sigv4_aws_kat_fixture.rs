//! Official AWS S3 Signature Version 4 documentation Known-Answer Test (KAT) vectors.
//!
//! These vectors use AWS's publicly documented example credentials from the
//! AWS S3 Signature Version 4 specification to verify byte-exact compatibility
//! against AWS's published reference signatures.

use std::collections::BTreeMap;

use dtfs_s3::addressing::resolve_address;
use dtfs_s3::auth::{
    authenticate_request_at, encode_aws_chunked, presign_url, sign_sigv4_headers, AuthOutcome,
    AuthScheme, AwsChunkedDecoder, PayloadMode, EMPTY_SHA256,
};
use dtfs_s3::config::{AnonymousRule, ResolvedConfig, S3CredentialConfig, S3GatewayConfig};
use http::{HeaderMap, HeaderValue};
use time::{Date, Duration, Month, OffsetDateTime};

const AWS_DOC_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_DOC_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn aws_example_resolved() -> ResolvedConfig {
    let mut cfg = S3GatewayConfig::default();
    cfg.region = "us-east-1".into();
    cfg.virtual_host_domains = vec!["s3.amazonaws.com".into()];
    cfg.admin_bearer_token = Some("admin-tok".into());
    cfg.credentials.push(S3CredentialConfig {
        access_key: AWS_DOC_ACCESS_KEY.into(),
        secret_key_env: None,
        secret_key: Some(AWS_DOC_SECRET_KEY.into()),
        uid: 1000,
        gid: 1000,
        groups: vec![],
        dtfs_bearer_token_env: None,
        dtfs_bearer_token: Some("user-tok".into()),
        is_admin: false,
    });
    cfg.anonymous_rules.push(AnonymousRule {
        bucket: "public-bkt".into(),
        prefix: "releases/".into(),
        uid: 65534,
        gid: 65534,
        groups: vec![],
        dtfs_bearer_token_env: None,
        dtfs_bearer_token: Some("anon-tok".into()),
    });
    cfg.resolve_credentials().unwrap()
}

fn aws_2013_timestamp() -> OffsetDateTime {
    Date::from_calendar_date(2013, Month::May, 24)
        .unwrap()
        .midnight()
        .assume_utc()
}

#[test]
fn official_aws_s3_get_object_header_sigv4_vector() {
    let resolved = aws_example_resolved();
    let now = aws_2013_timestamp();
    let mut headers = HeaderMap::new();
    headers.insert(
        "host",
        HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
    );
    headers.insert("range", HeaderValue::from_static("bytes=0-9"));

    let sig = sign_sigv4_headers(
        "GET",
        "/test.txt",
        &mut headers,
        EMPTY_SHA256,
        AWS_DOC_ACCESS_KEY,
        AWS_DOC_SECRET_KEY,
        "us-east-1",
        now,
    )
    .unwrap();
    // Exact AWS S3 official SigV4 GET Object test vector signature.
    assert_eq!(
        sig,
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );

    let target = resolve_address(
        Some("examplebucket.s3.amazonaws.com"),
        "/test.txt",
        &resolved.config.virtual_host_domains,
        "/",
        &resolved.config.bucket_aliases,
    )
    .unwrap();

    let outcome =
        authenticate_request_at("GET", "/test.txt", &headers, &[], &resolved, &target, now)
            .unwrap();
    match outcome {
        AuthOutcome::Authenticated {
            credential,
            payload_mode,
            scheme,
        } => {
            assert_eq!(credential.uid, 1000);
            assert_eq!(scheme, AuthScheme::AwsSigV4);
            assert_eq!(
                payload_mode,
                PayloadMode::SignedSingleChunk {
                    expected_sha256: EMPTY_SHA256.to_owned()
                }
            );
        }
        _ => panic!("expected Authenticated"),
    }
}

#[test]
fn official_aws_s3_presigned_url_vector_and_expiry() {
    let resolved = aws_example_resolved();
    let now = aws_2013_timestamp();
    let uri = presign_url(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        &[],
        AWS_DOC_ACCESS_KEY,
        AWS_DOC_SECRET_KEY,
        "us-east-1",
        now,
        86400,
    )
    .unwrap();
    // Exact AWS S3 official Presigned URL test vector signature.
    assert!(
        uri.contains(
            "X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        ),
        "unexpected presigned URI: {uri}"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        "host",
        HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
    );
    let target = resolve_address(
        Some("examplebucket.s3.amazonaws.com"),
        "/test.txt",
        &resolved.config.virtual_host_domains,
        "/",
        &resolved.config.bucket_aliases,
    )
    .unwrap();

    // Valid within expiry window
    let ok = authenticate_request_at(
        "GET",
        &uri,
        &headers,
        &[],
        &resolved,
        &target,
        now + Duration::seconds(3600),
    )
    .unwrap();
    assert!(matches!(
        ok,
        AuthOutcome::Authenticated {
            payload_mode: PayloadMode::Unsigned,
            ..
        }
    ));

    // Expired after 86401s -> 403 AccessDenied ("Request has expired")
    let expired = authenticate_request_at(
        "GET",
        &uri,
        &headers,
        &[],
        &resolved,
        &target,
        now + Duration::seconds(86401),
    )
    .unwrap_err();
    assert_eq!(expired.status, 403);
    assert_eq!(expired.code, "AccessDenied");

    // Tampered host fails signature verification
    headers.insert("host", HeaderValue::from_static("other.s3.amazonaws.com"));
    let bad_host = authenticate_request_at("GET", &uri, &headers, &[], &resolved, &target, now)
        .unwrap_err();
    assert_eq!(bad_host.code, "SignatureDoesNotMatch");
}

#[test]
fn official_aws_s3_chunked_streaming_sigv4_vector() {
    let resolved = aws_example_resolved();
    let now = aws_2013_timestamp();
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
    headers.insert("content-encoding", HeaderValue::from_static("aws-chunked"));
    headers.insert("content-length", HeaderValue::from_static("66824"));
    headers.insert(
        "x-amz-decoded-content-length",
        HeaderValue::from_static("66560"),
    );
    headers.insert(
        "x-amz-storage-class",
        HeaderValue::from_static("REDUCED_REDUNDANCY"),
    );

    let seed_sig = sign_sigv4_headers(
        "PUT",
        "/examplebucket/chunkObject.txt",
        &mut headers,
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        AWS_DOC_ACCESS_KEY,
        AWS_DOC_SECRET_KEY,
        "us-east-1",
        now,
    )
    .unwrap();
    // Exact AWS S3 official chunked seed signature.
    assert_eq!(
        seed_sig,
        "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"
    );

    let target = resolve_address(
        Some("s3.amazonaws.com"),
        "/examplebucket/chunkObject.txt",
        &resolved.config.virtual_host_domains,
        "/",
        &resolved.config.bucket_aliases,
    )
    .unwrap();

    let outcome = authenticate_request_at(
        "PUT",
        "/examplebucket/chunkObject.txt",
        &headers,
        &[],
        &resolved,
        &target,
        now,
    )
    .unwrap();
    let payload_mode = match outcome {
        AuthOutcome::Authenticated { payload_mode, .. } => payload_mode,
        _ => panic!("expected Authenticated"),
    };

    let chunk1 = vec![b'a'; 65536];
    let chunk2 = vec![b'a'; 1024];
    let encoded = encode_aws_chunked(
        &[&chunk1, &chunk2],
        true,
        &BTreeMap::new(),
        &seed_sig,
        AWS_DOC_SECRET_KEY,
        "20130524T000000Z",
        "us-east-1",
    );
    let enc_str = String::from_utf8_lossy(&encoded);
    // Exact AWS S3 official Content-Length (66824 bytes) & all 3 chunk signatures.
    assert_eq!(encoded.len(), 66824);
    assert!(enc_str.contains(
        "10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n"
    ));
    assert!(enc_str.contains(
        "400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n"
    ));
    assert!(enc_str.contains(
        "0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n"
    ));

    // Feed in small prime-sized slices (17 bytes) to stress every framing boundary.
    let mut decoder = AwsChunkedDecoder::from_payload_mode(&payload_mode).unwrap();
    let mut decoded = Vec::new();
    let mut done = false;
    for piece in encoded.chunks(17) {
        done = decoder.feed(piece, &mut decoded).unwrap();
    }
    assert!(done);
    let trailers = decoder.finish().unwrap();
    assert!(trailers.is_empty());
    assert_eq!(decoded.len(), 66560);
    assert!(decoded.iter().all(|&b| b == b'a'));
}
