use russh::keys::{Algorithm, PrivateKey};
use warpgate_common::helpers::rng::get_crypto_rng;

use crate::error::VaultError;

pub struct EphemeralKeypair {
    pub private_key: PrivateKey,
    /// OpenSSH public key in authorized_keys format ("type base64")
    pub public_key_openssh: String,
}

impl EphemeralKeypair {
    pub fn generate() -> Result<Self, VaultError> {
        let private_key =
            PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519)
                .map_err(|e| VaultError::KeyGen(e.to_string()))?;

        let public_key_openssh = {
            let pk = private_key.public_key();
            // russh's PublicKey implements Display as the wire-format base64 blob;
            // we need the authorized_keys line: "<algo> <base64>"
            use russh::keys::PublicKeyBase64;
            format!("{} {}", pk.algorithm(), pk.public_key_base64())
        };

        Ok(Self {
            private_key,
            public_key_openssh,
        })
    }
}
