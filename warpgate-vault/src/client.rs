use std::collections::HashMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use warpgate_common::VaultSshCaConfig;

use crate::error::VaultError;

pub struct VaultClient {
    http: reqwest::Client,
    address: String,
    token: String,
    mount_path: String,
}

#[derive(Debug)]
pub struct SignedCertificate {
    pub signed_key: String,
    pub lease_duration: u64,
    pub serial_number: String,
}

#[derive(Serialize)]
struct SignRequest<'a> {
    public_key: &'a str,
    valid_principals: String,
    cert_type: &'static str,
    extensions: HashMap<&'static str, &'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<&'a str>,
    metadata: HashMap<String, String>,
}

#[derive(Deserialize)]
struct VaultResponse {
    data: VaultSignData,
    #[serde(default)]
    lease_duration: u64,
}

#[derive(Deserialize)]
struct VaultSignData {
    signed_key: Option<String>,
    serial_number: Option<String>,
}

impl VaultClient {
    pub fn from_config(config: &VaultSshCaConfig) -> Result<Self, VaultError> {
        let token = if let Some(t) = &config.token {
            t.clone()
        } else if let Some(env_var) = &config.token_env {
            std::env::var(env_var).map_err(|_| VaultError::TokenEnvNotFound(env_var.clone()))?
        } else {
            return Err(VaultError::MissingToken);
        };

        let mut builder = reqwest::Client::builder();
        if config.tls_skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(ca_path) = &config.ca_cert_path {
            let pem = std::fs::read(ca_path)
                .map_err(|e| VaultError::CertParse(format!("read CA cert: {e}")))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| VaultError::CertParse(e.to_string()))?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| VaultError::CertParse(e.to_string()))?;

        Ok(Self {
            http,
            address: config.address.trim_end_matches('/').to_owned(),
            token,
            mount_path: config.mount_path.clone(),
        })
    }

    pub async fn sign_ssh_key(
        &self,
        public_key: &str,
        role: &str,
        valid_principals: &[&str],
        ttl: Option<&str>,
        metadata: HashMap<String, String>,
    ) -> Result<SignedCertificate, VaultError> {
        let url = format!("{}/v1/{}/sign/{}", self.address, self.mount_path, role);

        let mut extensions = HashMap::new();
        extensions.insert("permit-pty", "");

        let body = SignRequest {
            public_key,
            valid_principals: valid_principals.join(","),
            cert_type: "user",
            extensions,
            ttl,
            metadata,
        };

        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&body)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(VaultError::VaultApi { status, body });
        }

        let vault_resp: VaultResponse = resp.json().await?;

        let signed_key = vault_resp
            .data
            .signed_key
            .ok_or(VaultError::MissingSignedKey)?;

        let serial_number = vault_resp
            .data
            .serial_number
            .unwrap_or_default();

        Ok(SignedCertificate {
            signed_key,
            lease_duration: vault_resp.lease_duration,
            serial_number,
        })
    }
}

/// Parses the `valid_before` field from an OpenSSH certificate to get the exact expiry time.
///
/// The OpenSSH cert wire format (after base64 decode) is:
///   string  cert_type
///   string  nonce
///   ... (key-specific fields, ed25519: string pk)
///   uint64  serial
///   uint32  type
///   string  key_id
///   string  valid_principals
///   uint64  valid_after
///   uint64  valid_before
///   ...
pub fn parse_expiry_from_cert(signed_key: &str) -> Result<SystemTime, VaultError> {
    // Format: "<type> <base64> [comment]"
    let b64 = signed_key
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| VaultError::CertParse("missing base64 field".into()))?;

    let data = data_encoding::BASE64
        .decode(b64.as_bytes())
        .map_err(|e| VaultError::CertParse(format!("base64 decode: {e}")))?;

    let mut pos = 0usize;

    let read_u32 = |buf: &[u8], p: &mut usize| -> Result<u32, VaultError> {
        if *p + 4 > buf.len() {
            return Err(VaultError::CertParse("truncated cert (u32)".into()));
        }
        let v = u32::from_be_bytes(buf[*p..*p + 4].try_into().unwrap());
        *p += 4;
        Ok(v)
    };

    let read_u64 = |buf: &[u8], p: &mut usize| -> Result<u64, VaultError> {
        if *p + 8 > buf.len() {
            return Err(VaultError::CertParse("truncated cert (u64)".into()));
        }
        let v = u64::from_be_bytes(buf[*p..*p + 8].try_into().unwrap());
        *p += 8;
        Ok(v)
    };

    let skip_string = |buf: &[u8], p: &mut usize| -> Result<(), VaultError> {
        let len = read_u32(buf, p)? as usize;
        if *p + len > buf.len() {
            return Err(VaultError::CertParse("truncated cert (string)".into()));
        }
        *p += len;
        Ok(())
    };

    // cert_type string
    let type_len = read_u32(&data, &mut pos)? as usize;
    let cert_type = std::str::from_utf8(&data[pos..pos + type_len])
        .map_err(|_| VaultError::CertParse("invalid cert type".into()))?;
    pos += type_len;

    // skip nonce
    skip_string(&data, &mut pos)?;

    // skip key-specific fields based on cert type
    if cert_type.contains("ed25519") {
        // ed25519 public key: one string (32 bytes)
        skip_string(&data, &mut pos)?;
    } else if cert_type.contains("rsa") {
        // RSA: e (string), n (string)
        skip_string(&data, &mut pos)?;
        skip_string(&data, &mut pos)?;
    } else if cert_type.contains("ecdsa") {
        // ECDSA: identifier (string), public key (string)
        skip_string(&data, &mut pos)?;
        skip_string(&data, &mut pos)?;
    } else {
        return Err(VaultError::CertParse(format!("unknown cert type: {cert_type}")));
    }

    // serial (uint64)
    read_u64(&data, &mut pos)?;
    // type (uint32)
    read_u32(&data, &mut pos)?;
    // key_id (string)
    skip_string(&data, &mut pos)?;
    // valid_principals (string — packed list)
    skip_string(&data, &mut pos)?;
    // valid_after (uint64)
    read_u64(&data, &mut pos)?;
    // valid_before (uint64)
    let valid_before = read_u64(&data, &mut pos)?;

    if valid_before == u64::MAX {
        // No expiry — return a far future time (1 year from now)
        return Ok(SystemTime::now() + std::time::Duration::from_secs(365 * 24 * 3600));
    }

    Ok(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(valid_before))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, SystemTime};

    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use warpgate_common::VaultSshCaConfig;

    use super::*;

    fn make_config(address: &str) -> VaultSshCaConfig {
        VaultSshCaConfig {
            enabled: true,
            address: address.to_string(),
            token: Some("test-token".into()),
            mount_path: "ssh-test".into(),
            role: "test-role".into(),
            ..Default::default()
        }
    }

    // Minimal ed25519 OpenSSH certificate built by hand for parse_expiry tests.
    // This is a zero-content cert with a known valid_before timestamp.
    fn build_fake_ed25519_cert(valid_before: u64) -> String {
        use data_encoding::BASE64;

        let mut buf = Vec::new();

        let write_string = |buf: &mut Vec<u8>, s: &[u8]| {
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s);
        };
        let write_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_be_bytes());
        let write_u64 = |buf: &mut Vec<u8>, v: u64| buf.extend_from_slice(&v.to_be_bytes());

        write_string(&mut buf, b"ssh-ed25519-cert-v01@openssh.com"); // cert_type
        write_string(&mut buf, b"nonce123");                          // nonce
        write_string(&mut buf, &[0u8; 32]);                           // ed25519 public key (32 bytes)
        write_u64(&mut buf, 42);                                      // serial
        write_u32(&mut buf, 1);                                       // type = user
        write_string(&mut buf, b"test-key-id");                       // key_id
        write_string(&mut buf, b"");                                  // valid_principals (empty)
        write_u64(&mut buf, 0);                                       // valid_after
        write_u64(&mut buf, valid_before);                            // valid_before

        format!(
            "ssh-ed25519-cert-v01@openssh.com {}",
            BASE64.encode(&buf)
        )
    }

    // --- parse_expiry_from_cert ---

    #[test]
    fn parse_expiry_known_timestamp() {
        let ts = 1_700_000_000u64;
        let cert = build_fake_ed25519_cert(ts);
        let expiry = parse_expiry_from_cert(&cert).expect("should parse");
        let expected = SystemTime::UNIX_EPOCH + Duration::from_secs(ts);
        assert_eq!(expiry, expected);
    }

    #[test]
    fn parse_expiry_no_expiry() {
        let cert = build_fake_ed25519_cert(u64::MAX);
        let expiry = parse_expiry_from_cert(&cert).expect("should parse");
        // Should be approximately 1 year from now
        let now = SystemTime::now();
        assert!(expiry > now + Duration::from_secs(300 * 24 * 3600));
    }

    #[test]
    fn parse_expiry_bad_base64() {
        let err = parse_expiry_from_cert("ssh-ed25519-cert-v01@openssh.com !!!notbase64");
        assert!(err.is_err());
    }

    #[test]
    fn parse_expiry_missing_b64_field() {
        let err = parse_expiry_from_cert("no-space-here");
        assert!(err.is_err());
    }

    // --- VaultClient::sign_ssh_key ---

    #[tokio::test]
    async fn sign_ssh_key_success() {
        let server = MockServer::start().await;

        let fake_cert = build_fake_ed25519_cert(9_999_999_999);
        Mock::given(method("POST"))
            .and(path("/v1/ssh-test/sign/test-role"))
            .and(header("X-Vault-Token", "test-token"))
            .and(body_partial_json(serde_json::json!({
                "cert_type": "user"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "signed_key": fake_cert,
                    "serial_number": "serial-abc"
                },
                "lease_duration": 3600
            })))
            .mount(&server)
            .await;

        let cfg = make_config(&server.uri());
        let client = VaultClient::from_config(&cfg).expect("build client");
        let result = client
            .sign_ssh_key("ssh-ed25519 AAAA...", "test-role", &["ubuntu"], None, HashMap::new())
            .await
            .expect("sign should succeed");

        assert_eq!(result.serial_number, "serial-abc");
        assert_eq!(result.lease_duration, 3600);
    }

    #[tokio::test]
    async fn sign_ssh_key_401_returns_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/ssh-test/sign/test-role"))
            .respond_with(ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#))
            .mount(&server)
            .await;

        let cfg = make_config(&server.uri());
        let client = VaultClient::from_config(&cfg).expect("build client");
        let err = client
            .sign_ssh_key("ssh-ed25519 AAAA...", "test-role", &["ubuntu"], None, HashMap::new())
            .await
            .expect_err("should fail with 403");

        assert!(matches!(err, VaultError::VaultApi { status: 403, .. }));
    }

    #[test]
    fn from_config_missing_token_returns_error() {
        let cfg = VaultSshCaConfig {
            enabled: true,
            address: "http://vault:8200".into(),
            token: None,
            token_env: None,
            mount_path: "ssh".into(),
            role: "role".into(),
            ..Default::default()
        };
        let err = VaultClient::from_config(&cfg).expect_err("should fail");
        assert!(matches!(err, VaultError::MissingToken));
    }

    #[test]
    fn from_config_token_env_not_found() {
        let cfg = VaultSshCaConfig {
            enabled: true,
            address: "http://vault:8200".into(),
            token: None,
            token_env: Some("VAULT_TOKEN_NONEXISTENT_12345".into()),
            mount_path: "ssh".into(),
            role: "role".into(),
            ..Default::default()
        };
        let err = VaultClient::from_config(&cfg).expect_err("should fail");
        assert!(matches!(err, VaultError::TokenEnvNotFound(_)));
    }
}
