use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::env;

type HmacSha256 = Hmac<Sha256>;

pub fn load_key() -> Result<[u8; 32], String> {
    let value = env::var("SECUREVAULT_HMAC_KEY").map_err(|_| "HMAC key not configured")?;

    let bytes = hex::decode(value.trim()).map_err(|_| "Invalid key format")?;

    bytes
        .try_into()
        .map_err(|_| "HMAC key must be 32 bytes".into())
}

pub fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sign(key: &[u8; 32], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("Invalid HMAC key");

    mac.update(data);

    hex::encode(mac.finalize().into_bytes())
}

pub fn verify(key: &[u8; 32], data: &[u8], signature: &str) -> bool {
    let Ok(signature) = hex::decode(signature.trim()) else {
        return false;
    };

    let mut mac = HmacSha256::new_from_slice(key).expect("Invalid HMAC key");

    mac.update(data);

    mac.verify_slice(&signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_correct() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn valid_hmac() {
        let key = [1u8; 32];
        let data = b"SecureVault users";
        let signature = sign(&key, data);

        assert!(verify(&key, data, &signature));
    }

    #[test]
    fn modified_data_rejected() {
        let key = [1u8; 32];
        let signature = sign(&key, b"Operator");

        assert!(!verify(&key, b"Admin", &signature));
    }

    #[test]
    fn wrong_key_rejected() {
        let key = [1u8; 32];
        let mut wrong_key = key;
        wrong_key[0] ^= 1;

        let signature = sign(&key, b"SecureVault");

        assert!(!verify(&wrong_key, b"SecureVault", &signature));
    }

    #[test]
    fn invalid_signature_rejected() {
        let key = [1u8; 32];

        assert!(!verify(&key, b"SecureVault", "invalid"));
    }
}
