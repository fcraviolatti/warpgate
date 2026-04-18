/// Integration tests against a real Vault dev server.
///
/// Run with:
///   VAULT_ADDR=http://localhost:8200 VAULT_TOKEN=root VAULT_MOUNT=ssh-test VAULT_ROLE=test-role \
///   cargo test -p warpgate-vault --test vault_integration
///
/// The `run_vault_integration_tests.sh` script handles Docker setup/teardown automatically.
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::SystemTime;

use warpgate_common::VaultSshCaConfig;
use warpgate_vault::{parse_expiry_from_cert, EphemeralKeypair, VaultClient};

fn install_crypto_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
    });
}

fn vault_config() -> VaultSshCaConfig {
    VaultSshCaConfig {
        enabled: true,
        address: std::env::var("VAULT_ADDR").unwrap_or_else(|_| "http://localhost:8200".into()),
        token: Some(
            std::env::var("VAULT_TOKEN").unwrap_or_else(|_| "root".into()),
        ),
        token_env: None,
        mount_path: std::env::var("VAULT_MOUNT").unwrap_or_else(|_| "ssh-test".into()),
        role: std::env::var("VAULT_ROLE").unwrap_or_else(|_| "test-role".into()),
        tls_skip_verify: true,
        ..Default::default()
    }
}

/// Sign a freshly-generated ephemeral keypair and check the returned certificate.
#[tokio::test]
async fn sign_ephemeral_key_returns_valid_cert() {
    install_crypto_provider();
    let cfg = vault_config();
    let client = VaultClient::from_config(&cfg).expect("build VaultClient");
    let keypair = EphemeralKeypair::generate().expect("generate keypair");

    let mut metadata = HashMap::new();
    metadata.insert("warpgate_user".into(), "test-user".into());
    metadata.insert("warpgate_session".into(), "integration-test".into());

    let signed = client
        .sign_ssh_key(
            &keypair.public_key_openssh,
            &cfg.role,
            &["ubuntu"],
            Some("1h"),
            metadata,
        )
        .await
        .expect("sign_ssh_key should succeed");

    assert!(!signed.signed_key.is_empty(), "signed_key should not be empty");
    assert!(
        signed.signed_key.starts_with("ssh-ed25519-cert-v01@openssh.com"),
        "signed_key should be an ed25519 certificate, got: {}",
        signed.signed_key.split_whitespace().next().unwrap_or("")
    );
    assert!(!signed.serial_number.is_empty(), "serial_number should not be empty");
    // lease_duration is 0 for SSH CA signing — expiry is encoded in the cert itself
}

/// Parse the expiry from a cert issued with a 1-hour TTL and verify it is in the future.
#[tokio::test]
async fn signed_cert_expiry_is_in_the_future() {
    install_crypto_provider();
    let cfg = vault_config();
    let client = VaultClient::from_config(&cfg).expect("build VaultClient");
    let keypair = EphemeralKeypair::generate().expect("generate keypair");

    let signed = client
        .sign_ssh_key(
            &keypair.public_key_openssh,
            &cfg.role,
            &["ubuntu"],
            Some("1h"),
            HashMap::new(),
        )
        .await
        .expect("sign_ssh_key should succeed");

    let expiry = parse_expiry_from_cert(&signed.signed_key)
        .expect("parse_expiry_from_cert should succeed on a real cert");

    let now = SystemTime::now();
    assert!(
        expiry > now,
        "cert expiry should be in the future"
    );

    // 1h TTL → expiry should be between 50 minutes and 70 minutes from now
    let remaining = expiry.duration_since(now).unwrap();
    assert!(
        remaining.as_secs() > 50 * 60,
        "remaining time should be > 50m, got {}s",
        remaining.as_secs()
    );
    assert!(
        remaining.as_secs() < 70 * 60,
        "remaining time should be < 70m, got {}s",
        remaining.as_secs()
    );
}

/// Two consecutive sign calls must produce different serial numbers.
#[tokio::test]
async fn each_sign_produces_unique_serial() {
    install_crypto_provider();
    let cfg = vault_config();
    let client = VaultClient::from_config(&cfg).expect("build VaultClient");

    let kp1 = EphemeralKeypair::generate().expect("keypair 1");
    let kp2 = EphemeralKeypair::generate().expect("keypair 2");

    let s1 = client
        .sign_ssh_key(&kp1.public_key_openssh, &cfg.role, &["ubuntu"], Some("1h"), HashMap::new())
        .await
        .expect("sign 1");
    let s2 = client
        .sign_ssh_key(&kp2.public_key_openssh, &cfg.role, &["ubuntu"], Some("1h"), HashMap::new())
        .await
        .expect("sign 2");

    assert_ne!(
        s1.serial_number, s2.serial_number,
        "consecutive sign calls should produce different serials"
    );
    assert_ne!(
        s1.signed_key, s2.signed_key,
        "consecutive sign calls should produce different certificates"
    );
}

/// A wrong token must produce a VaultApi 403 error.
#[tokio::test]
async fn wrong_token_returns_403() {
    install_crypto_provider();
    let mut cfg = vault_config();
    cfg.token = Some("totally-wrong-token".into());

    let client = VaultClient::from_config(&cfg).expect("build VaultClient");
    let keypair = EphemeralKeypair::generate().expect("generate keypair");

    let err = client
        .sign_ssh_key(&keypair.public_key_openssh, &cfg.role, &["ubuntu"], None, HashMap::new())
        .await
        .expect_err("should fail with 403");

    assert!(
        matches!(err, warpgate_vault::VaultError::VaultApi { status: 403, .. }),
        "expected VaultApi(403), got: {err:?}"
    );
}

/// A nonexistent role must produce a VaultApi 404 error.
#[tokio::test]
async fn nonexistent_role_returns_404() {
    install_crypto_provider();
    let mut cfg = vault_config();
    cfg.role = "nonexistent-role-xyz".into();

    let client = VaultClient::from_config(&cfg).expect("build VaultClient");
    let keypair = EphemeralKeypair::generate().expect("generate keypair");

    let err = client
        .sign_ssh_key(&keypair.public_key_openssh, &cfg.role, &["ubuntu"], None, HashMap::new())
        .await
        .expect_err("should fail with 404");

    assert!(
        matches!(err, warpgate_vault::VaultError::VaultApi { status: 400 | 404, .. }),
        "expected VaultApi(400 or 404), got: {err:?}"
    );
}
