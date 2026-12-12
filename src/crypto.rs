use base64::prelude::*;
use ring::aead::{Aad, AES_256_GCM, LessSafeKey, Nonce, NONCE_LEN, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};

pub fn sha256_hex(text: &str) -> String {
    let d = digest(&SHA256, text.as_bytes());
    hex::encode(d.as_ref())
}

const PREFIX_V1: &str = "enc:v1:";

/// AES-256-GCM authenticated secret box for encrypting sensitive settings stored in SQLite.
#[derive(Clone)]
pub struct SecretBox {
    key_bytes: [u8; 32],
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBox").finish_non_exhaustive()
    }
}

impl SecretBox {
    /// Parse a 32-byte encryption key from either 64 hex characters or standard/URL-safe base64.
    pub fn from_env_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("SETTINGS_ENCRYPTION_KEY cannot be empty".to_string());
        }

        let decoded = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            hex::decode(trimmed)
                .map_err(|e| format!("Invalid hex SETTINGS_ENCRYPTION_KEY: {}", e))?
        } else {
            BASE64_STANDARD
                .decode(trimmed)
                .or_else(|_| BASE64_STANDARD_NO_PAD.decode(trimmed))
                .or_else(|_| BASE64_URL_SAFE.decode(trimmed))
                .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|e| {
                    format!(
                        "SETTINGS_ENCRYPTION_KEY must be 64 hex chars or base64-encoded 32 bytes: {}",
                        e
                    )
                })?
        };

        let key_bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
            format!(
                "SETTINGS_ENCRYPTION_KEY must decode to exactly 32 bytes (got {})",
                v.len()
            )
        })?;

        Ok(Self { key_bytes })
    }

    fn less_safe_key(&self) -> Result<LessSafeKey, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key_bytes)
            .map_err(|_| "Failed initializing AES-256-GCM key".to_string())?;
        Ok(LessSafeKey::new(unbound))
    }

    /// Encrypt plaintext into `"enc:v1:<base64(nonce || ciphertext || tag)>"`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| "Failed generating AES-GCM nonce".to_string())?;

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let key = self.less_safe_key()?;

        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

        let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&in_out);

        Ok(format!("{}{}", PREFIX_V1, BASE64_STANDARD.encode(combined)))
    }

    /// Decrypt an `"enc:v1:..."` ciphertext produced by `encrypt`.
    pub fn decrypt(&self, stored: &str) -> Result<String, String> {
        let encoded = stored
            .trim()
            .strip_prefix(PREFIX_V1)
            .ok_or_else(|| "Stored secret missing expected 'enc:v1:' ciphertext prefix".to_string())?;

        let mut raw = BASE64_STANDARD
            .decode(encoded)
            .map_err(|e| format!("Invalid encrypted secret base64: {}", e))?;

        if raw.len() <= NONCE_LEN {
            return Err("Encrypted secret payload is truncated".to_string());
        }

        let (nonce_slice, ciphertext) = raw.split_at_mut(NONCE_LEN);
        let nonce_arr: [u8; NONCE_LEN] = nonce_slice
            .try_into()
            .map_err(|_| "Invalid nonce length".to_string())?;
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let key = self.less_safe_key()?;

        let plaintext = key
            .open_in_place(nonce, Aad::empty(), ciphertext)
            .map_err(|_| "Encrypted secret authentication failed (wrong key or tampered data)".to_string())?;

        String::from_utf8(plaintext.to_vec())
            .map_err(|e| format!("Decrypted secret is not valid UTF-8: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_KEY_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HEX_KEY_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn test_encrypt_decrypt_roundtrip_and_unique_nonces() {
        let sb = SecretBox::from_env_str(HEX_KEY_A).expect("valid hex key");
        let secret = "sk-proj-super-secret-upstream-token-12345";

        let c1 = sb.encrypt(secret).expect("encrypt 1");
        let c2 = sb.encrypt(secret).expect("encrypt 2");
        assert!(c1.starts_with("enc:v1:"));
        assert!(c2.starts_with("enc:v1:"));
        assert_ne!(c1, c2, "Random nonces must prevent identical ciphertexts");

        assert_eq!(sb.decrypt(&c1).expect("decrypt 1"), secret);
        assert_eq!(sb.decrypt(&c2).expect("decrypt 2"), secret);
    }

    #[test]
    fn test_base64_key_and_tamper_wrong_key_rejections() {
        let b64_key = BASE64_STANDARD.encode([0x42u8; 32]);
        let sb_a = SecretBox::from_env_str(&b64_key).expect("valid base64 key");
        let sb_b = SecretBox::from_env_str(HEX_KEY_B).expect("valid other key");

        let ct = sb_a.encrypt("secret-value").expect("encrypt");
        assert!(sb_b.decrypt(&ct).is_err(), "Wrong key must fail decryption");

        let mut tampered = ct.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(sb_a.decrypt(&tampered).is_err(), "Tampered ciphertext must fail");

        assert!(sb_a.decrypt("sk-raw-plaintext").is_err(), "Unencrypted prefix must fail");
        assert!(SecretBox::from_env_str("too-short").is_err());
    }
}
