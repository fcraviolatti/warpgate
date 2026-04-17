use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vault token not configured: set vault_ssh_ca.token or vault_ssh_ca.token_env")]
    MissingToken,

    #[error("Vault token env var '{0}' not found in environment")]
    TokenEnvNotFound(String),

    #[error("Vault request failed: {0}")]
    Request(#[from] reqwest::Error),

    #[error("Vault returned error {status}: {body}")]
    VaultApi { status: u16, body: String },

    #[error("Vault response missing signed_key field")]
    MissingSignedKey,

    #[error("Failed to parse SSH certificate: {0}")]
    CertParse(String),

    #[error("Failed to generate ed25519 keypair: {0}")]
    KeyGen(String),
}
