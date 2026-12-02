use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature;
use serde::Deserialize;
use std::fs;
use time::macros::format_description;
use time::{Date, OffsetDateTime};

const PUBLIC_KEY: &str = include_str!("../scripts/lab8/public_pkcs1.pem");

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

    let signed = fs::read("scripts/lab8/license.sig").map_err(|_| "Signature file missing")?;

    let encoded: String = PUBLIC_KEY
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();

    let public_key = STANDARD
        .decode(encoded)
        .map_err(|_| "Invalid public key encoding")?;

    let verifier =
        signature::UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, public_key);

    verifier
        .verify(&data, &signed)
        .map_err(|_| "License signature verification failed")?;

    let license: License = serde_json::from_slice(&data).map_err(|_| "Invalid license format")?;

    if license.product_id != "SecureVault" {
        return Err("Invalid product".into());
    }

    if license.license_type != "Trialware" {
        return Err("Invalid license type".into());
    }

    let format = format_description!("[year]-[month]-[day]");

    let issued = Date::parse(&license.issued_at, format).map_err(|_| "Invalid issue date")?;

    let expires =
        Date::parse(&license.expires_at, format).map_err(|_| "Invalid expiration date")?;

    let today = OffsetDateTime::now_utc().date();

    if (expires - issued).whole_days() != 30 {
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
