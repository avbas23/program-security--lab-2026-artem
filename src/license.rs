use chrono::{NaiveDate, Utc};
use rsa::RsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::pss::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use serde::Deserialize;
use std::fs;

const PUBLIC_KEY: &str = include_str!("../scripts/lab8/public.pem");

#[derive(Deserialize)]
pub struct License {
    pub product_id: String,
    pub license_id: String,
    pub owner: String,
    pub license_type: String,
    pub issued_at: String,
    pub expires_at: String,
    pub features: Vec<String>,
}

pub fn verify_license() -> Result<License, String> {
    let data = fs::read("scripts/lab8/license.json").map_err(|_| "License file missing")?;

    let signature = fs::read("scripts/lab8/license.sig").map_err(|_| "Signature file missing")?;

    let public_key =
        RsaPublicKey::from_public_key_pem(PUBLIC_KEY).map_err(|_| "Invalid public key")?;

    let verifier = VerifyingKey::<Sha256>::new(public_key);

    let signature =
        Signature::try_from(signature.as_slice()).map_err(|_| "Invalid signature format")?;

    verifier
        .verify(&data, &signature)
        .map_err(|_| "License signature verification failed")?;

    let license: License = serde_json::from_slice(&data).map_err(|_| "Invalid license format")?;

    if license.product_id != "SecureVault" {
        return Err("Invalid product".into());
    }

    if license.license_type != "Trialware" {
        return Err("Invalid license type".into());
    }

    let issued = NaiveDate::parse_from_str(&license.issued_at, "%Y-%m-%d")
        .map_err(|_| "Invalid issue date")?;

    let expires = NaiveDate::parse_from_str(&license.expires_at, "%Y-%m-%d")
        .map_err(|_| "Invalid expiration date")?;

    let today = Utc::now().date_naive();

    if (expires - issued).num_days() != 30 {
        return Err("Invalid trial duration".into());
    }

    if today < issued {
        return Err("License not active yet".into());
    }

    if today >= expires {
        return Err("License expired".into());
    }

    Ok(license)
}

impl License {
    pub fn allows(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}
