//! Zero-unsafe Pure Rust edge connector for autonomous & robotic teleoperation.
//!
//! Enforces a fail-closed authorization boundary before an actuator controller
//! executes `robotics.teleop_actuate`:
//! - Binds `trace_id` across agents (e.g. `vision-agent` -> `actuator-agent`)
//!   so camera/sensor prompt injection taint blocks unapproved motion.
//! - Rejects torque requests exceeding the local physical envelope before any
//!   network round-trip, and requires a single-use `execution_permit` co-signed
//!   by `teygu-shield` and `teygu-witness` for commands within bounds.
//! - Authenticates every request with HMAC-SHA256 (`X-Teygu-Client-Mac`).

#![forbid(unsafe_code)]

use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct TeleopActuateIntent<'a> {
    pub intent_id: &'a str,
    pub actor_id: &'a str,
    pub session_id: &'a str,
    pub trace_id: &'a str,
    pub audience: &'a str,
    pub capability: &'a str,
    pub torque_nm: u64,
    pub max_torque_nm: u64,
    pub envelope_id: &'a str,
    pub nonce: u64,
    pub expires_at_unix: u64,
    pub policy_version: u32,
}

#[derive(Debug, Deserialize)]
pub struct TeleopVerdict {
    pub allowed: bool,
    pub decision: String,
    pub reason: Option<String>,
    pub execution_permit: Option<serde_json::Value>,
}

#[derive(Debug)]
pub enum TeleopError {
    LocalPhysicalCapExceeded { requested_nm: u64, max_nm: u64 },
    SerializationFailed,
    ShieldUnavailable,
    Denied(String),
}

/// Compute standard HMAC-SHA256 hex digest (`X-Teygu-Client-Mac`) using `sha2`.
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

/// Fail-closed gate before forwarding a command to a robotic actuator bus.
///
/// Local physical bounds (`torque_nm <= max_torque_nm`) are enforced first,
/// followed by a signed call to local `teygu-shield` (`http://127.0.0.1:8910/v1/evaluate`).
pub async fn authorize_teleop_actuation(
    client: &Client,
    shield_url: &str,
    client_hmac_key: &[u8; 32],
    intent: &TeleopActuateIntent<'_>,
) -> Result<TeleopVerdict, TeleopError> {
    if intent.torque_nm > intent.max_torque_nm {
        return Err(TeleopError::LocalPhysicalCapExceeded {
            requested_nm: intent.torque_nm,
            max_nm: intent.max_torque_nm,
        });
    }

    let payload_bytes =
        serde_json::to_vec(intent).map_err(|_| TeleopError::SerializationFailed)?;
    let mac = hmac_sha256_hex(client_hmac_key, &payload_bytes);

    let resp = client
        .post(shield_url)
        .timeout(Duration::from_millis(800))
        .header("content-type", "application/json")
        .header("x-teygu-client-mac", mac)
        .body(payload_bytes)
        .send()
        .await
        .map_err(|_| TeleopError::ShieldUnavailable)?;

    if !resp.status().is_success() {
        return Err(TeleopError::Denied(format!("http_{}", resp.status().as_u16())));
    }

    let verdict: TeleopVerdict = resp
        .json()
        .await
        .map_err(|_| TeleopError::Denied("invalid_verdict_json".to_string()))?;

    if !verdict.allowed || verdict.decision != "ALLOW" || verdict.execution_permit.is_none() {
        let code = verdict
            .reason
            .unwrap_or_else(|| "shield_rejected_teleop".to_string());
        return Err(TeleopError::Denied(code));
    }

    Ok(verdict)
}
