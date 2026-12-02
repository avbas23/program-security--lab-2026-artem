use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};

pub fn generate_key() -> [u8; 32] {
    Aes256Gcm::generate_key(&mut OsRng).into()
}

pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid key")?;

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| "Encryption failed")?;

    let mut result = nonce.to_vec();
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

pub fn decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 28 {
        return Err("Invalid encrypted data".into());
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid key")?;

    let nonce = Nonce::from_slice(&data[..12]);

    cipher
        .decrypt(nonce, &data[12..])
        .map_err(|_| "Authentication failed".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_decryption() {
        let key = generate_key();
        let text = b"SecureVault secret";

        let encrypted = encrypt(&key, text).unwrap();
        let decrypted = decrypt(&key, &encrypted).unwrap();

        assert_eq!(decrypted, text);
    }

    #[test]
    fn different_nonces() {
        let key = generate_key();

        let first = encrypt(&key, b"Secret").unwrap();
        let second = encrypt(&key, b"Secret").unwrap();

        assert_ne!(&first[..12], &second[..12]);
    }

    #[test]
    fn tampered_data_rejected() {
        let key = generate_key();
        let mut encrypted = encrypt(&key, b"Secret").unwrap();

        encrypted[12] ^= 1;

        assert!(decrypt(&key, &encrypted).is_err());
    }

    #[test]
    fn wrong_key_rejected() {
        let key = generate_key();
        let wrong_key = generate_key();

        let encrypted = encrypt(&key, b"Secret").unwrap();

        assert!(decrypt(&wrong_key, &encrypted).is_err());
    }

    #[test]
    fn invalid_data_rejected() {
        let key = generate_key();

        assert!(decrypt(&key, b"Invalid").is_err());
    }
}
