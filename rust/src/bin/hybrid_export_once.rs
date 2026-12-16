//! Offline key provisioning, signing and verification for detached hybrid export signatures.

use aigov_audit::audit_export_signing::read_seed_hex_from_reader;
use aigov_audit::hybrid_export_signing::{
    hybrid_public_keys, sign_hybrid_export, verify_hybrid_export, HybridExportSignature,
    HybridExportTrust,
};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

const USAGE: &str = "keygen ISSUER ACTIVE_FROM ED_SEED_FILE ML_SEED_FILE TRUST_FILE | \
sign EXPORT TRUST SIGNER CREATED EXPIRES_OR_- ED_SEED_FILE ML_SEED_FILE OUTPUT | verify EXPORT SIGNATURE TRUST";

fn read_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let file = File::open(path).map_err(|e| format!("open JSON: {}", e.kind()))?;
    serde_json::from_reader(file).map_err(|e| format!("invalid JSON: {e}"))
}

fn write_new(path: &str, data: &[u8], secret: bool) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = secret;
    let mut file = options
        .open(Path::new(path))
        .map_err(|e| format!("create file: {}", e.kind()))?;
    file.write_all(data)
        .map_err(|e| format!("write file: {}", e.kind()))
}

fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("open seed: {}", e.kind()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("inspect seed: {}", e.kind()))?;
    if !metadata.is_file() {
        return Err("seed must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("seed file must be accessible only to its owner".into());
        }
    }
    read_seed_hex_from_reader(file)
}

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [cmd, issuer, active, ed_path, ml_path, trust_path] if cmd == "keygen" => {
            use aigov_audit::policy_signing::canonical_utc_timestamp;
            if canonical_utc_timestamp(active)? != *active {
                return Err("active_from_utc must be canonical UTC".into());
            }
            if issuer.is_empty()
                || issuer.len() > 256
                || !issuer.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err("invalid issuer".into());
            }
            let ed: [u8; 32] = rand::random();
            let ml: [u8; 32] = rand::random();
            let (ed_pub, ml_pub) = hybrid_public_keys(&ed, &ml)?;
            let trust = HybridExportTrust {
                issuer_id: issuer.clone(),
                ed25519_public_key_base64: ed_pub,
                ml_dsa_65_public_key_base64: ml_pub,
                active_from_utc: active.clone(),
                active_until_utc: None,
                revoked: false,
            };
            write_new(ed_path, format!("{}\n", hex::encode(ed)).as_bytes(), true)?;
            write_new(ml_path, format!("{}\n", hex::encode(ml)).as_bytes(), true)?;
            write_new(
                trust_path,
                &serde_json::to_vec_pretty(&trust).map_err(|e| e.to_string())?,
                false,
            )
        }
        [cmd, export, trust, signer, created, expires, ed_path, ml_path, output]
            if cmd == "sign" =>
        {
            let export: Value = read_json(export)?;
            let trust: HybridExportTrust = read_json(trust)?;
            let ed = read_seed(ed_path)?;
            let ml = read_seed(ml_path)?;
            let expires = if expires == "-" {
                None
            } else {
                Some(expires.as_str())
            };
            let sig = sign_hybrid_export(
                &export,
                &trust,
                signer,
                created,
                expires,
                &ed,
                &ml,
                Utc::now(),
            )?;
            write_new(
                output,
                &serde_json::to_vec_pretty(&sig).map_err(|e| e.to_string())?,
                false,
            )
        }
        [cmd, export, signature, trust] if cmd == "verify" => {
            let export: Value = read_json(export)?;
            let signature: HybridExportSignature = read_json(signature)?;
            let trust: HybridExportTrust = read_json(trust)?;
            verify_hybrid_export(&export, &signature, &trust, Utc::now())?;
            println!("Both hybrid signatures verified");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
