//! Zero-unsafe Pure Rust Axum/Reqwest connector for TEYGU Shield & Keyless Enforcer.
//! Evaluates requests with HMAC-SHA256 authentication and fails closed on denial or timeout.

#![forbid(unsafe_code)]

use axum::http::StatusCode;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Serialize)]
pub struct ShieldIntent<'a> {
    pub intent_id: &'a str,
    pub actor_id: &'a str,
    pub session_id: &'a str,
    pub nonce: u64,
    pub expires_at_unix: u64,
    pub policy_version: u32,
    pub audience: &'a str,
}

#[derive(Deserialize)]
pub struct ShieldVerdict {
    pub allowed: bool,
    pub decision: String,
    pub execution_permit: Option<serde_json::Value>,
}

/// Compute standard HMAC-SHA256 hex header (`X-Teygu-Client-Mac`) using `sha2`.
pub fn hmac_sha256_hex(key: &[u8], body: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(body);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// Fail-closed call to local `teygu-shield` (`http://127.0.0.1:8910/v1/evaluate`).
pub async fn authorize_action(
    client: &Client,
    shield_url: &str,
    client_hmac_key: &[u8; 32],
    payload_bytes: &[u8],
) -> Result<ShieldVerdict, StatusCode> {
    let mac = hmac_sha256_hex(client_hmac_key, payload_bytes);
    let resp = client
        .post(shield_url)
        .timeout(Duration::from_millis(1500))
        .header("content-type", "application/json")
        .header("x-teygu-client-mac", mac)
        .body(payload_bytes.to_vec())
        .send()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    if !resp.status().is_success() {
        return Err(StatusCode::FORBIDDEN);
    }
    let verdict: ShieldVerdict = resp.json().await.map_err(|_| StatusCode::FORBIDDEN)?;
    if !verdict.allowed || verdict.decision != "ALLOW" || verdict.execution_permit.is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(verdict)
}
