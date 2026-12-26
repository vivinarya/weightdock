//! Ed25519 key generation, attestation signing, and verification (`model-audit.attestation.v1`).

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::pkcs8::{
    spki::der::pem::LineEnding, DecodePrivateKey, DecodePublicKey, EncodePrivateKey,
    EncodePublicKey,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::AuditError;
use crate::models::AuditReport;

/// Schema identifier embedded in signed provenance attestations.
pub const ATTESTATION_SCHEMA: &str = "model-audit.attestation.v1";

/// Serializes any JSON value with recursively sorted object keys and compact separators
/// (`","` / `":"`), matching Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(ks) = serde_json::to_string(k) {
                    out.push_str(&ks);
                }
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => {
            if let Ok(s) = serde_json::to_string(other) {
                out.push_str(&s);
            }
        }
    }
}

/// Generates an Ed25519 keypair and writes PKCS8 private key PEM and SPKI public key PEM.
///
/// # Errors
///
/// Returns [`AuditError::Io`] or [`AuditError::Crypto`] if key encoding or writing fails.
pub fn generate_keypair(priv_path: &Path, pub_path: &Path) -> Result<(), AuditError> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    if let Some(parent) = priv_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| AuditError::io(parent, e))?;
        }
    }
    if let Some(parent) = pub_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| AuditError::io(parent, e))?;
        }
    }

    let priv_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| AuditError::Crypto(format!("failed to encode PKCS8 private key: {e}")))?;
    let pub_pem = verifying_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| AuditError::Crypto(format!("failed to encode SPKI public key: {e}")))?;

    fs::write(priv_path, priv_pem.as_bytes()).map_err(|e| AuditError::io(priv_path, e))?;
    fs::write(pub_path, pub_pem.as_bytes()).map_err(|e| AuditError::io(pub_path, e))?;
    Ok(())
}

/// Signs an [`AuditReport`] using an Ed25519 PKCS8 PEM private key.
///
/// # Errors
///
/// Returns [`AuditError::Io`], [`AuditError::Json`], or [`AuditError::Crypto`] on failure.
pub fn sign_attestation(report: &AuditReport, priv_key_path: &Path) -> Result<Value, AuditError> {
    let pem = fs::read_to_string(priv_key_path).map_err(|e| AuditError::io(priv_key_path, e))?;
    let signing_key = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| AuditError::Crypto(format!("invalid Ed25519 PKCS8 private key: {e}")))?;

    let findings_val = serde_json::to_value(&report.findings)?;
    let findings_canonical = canonical_json(&findings_val);
    let findings_sha256 = hex::encode(Sha256::digest(findings_canonical.as_bytes()));

    let verdict_val = match &report.verdict {
        Some(v) => serde_json::to_value(v)?,
        None => Value::Null,
    };
    let stage3_val = match &report.stage3 {
        Some(s3) => serde_json::to_value(s3)?,
        None => Value::Null,
    };
    let stage4_val = match &report.stage4 {
        Some(s4) => serde_json::to_value(s4)?,
        None => Value::Null,
    };

    let payload = json!({
        "schema": ATTESTATION_SCHEMA,
        "timestamp": report.timestamp,
        "model_path": report.model_path,
        "base_path": report.base_path,
        "weight_merkle_root": report.stage1.weight_merkle_root,
        "verdict": verdict_val,
        "stage2_abliteration_score": report.stage2.as_ref().map(|s| s.abliteration_score),
        "stage2_sparse_ffn_outlier_layers": report.stage2.as_ref().map(|s| s.sparse_ffn_outlier_layers),
        "stage2_max_norm_ratio_deviation": report.stage2.as_ref().map(|s| s.max_norm_ratio_deviation),
        "stage3": stage3_val,
        "stage4": stage4_val,
        "findings_count": report.findings.len(),
        "findings_sha256": findings_sha256,
    });

    let canonical = canonical_json(&payload);
    let signature = signing_key.sign(canonical.as_bytes());
    let signature_b64 = BASE64_STANDARD.encode(signature.to_bytes());

    Ok(json!({
        "payload": payload,
        "signature_b64": signature_b64,
    }))
}

/// Verifies a signed provenance attestation JSON document against an Ed25519 SPKI PEM public key.
///
/// Returns `Ok(false)` if the attestation structure, schema, base64 signature, or cryptographic
/// verification is invalid.
///
/// # Errors
///
/// Returns [`AuditError::Io`] or [`AuditError::Crypto`] if the public key file cannot be read or parsed.
pub fn verify_attestation(attestation: &Value, pub_key_path: &Path) -> Result<bool, AuditError> {
    let pem = fs::read_to_string(pub_key_path).map_err(|e| AuditError::io(pub_key_path, e))?;
    let verifying_key = VerifyingKey::from_public_key_pem(&pem)
        .map_err(|e| AuditError::Crypto(format!("invalid Ed25519 SPKI public key: {e}")))?;

    let Some(obj) = attestation.as_object() else {
        return Ok(false);
    };
    let Some(payload) = obj.get("payload") else {
        return Ok(false);
    };
    if !payload.is_object() {
        return Ok(false);
    }
    if payload.get("schema").and_then(Value::as_str) != Some(ATTESTATION_SCHEMA) {
        return Ok(false);
    }
    let Some(sig_b64) = obj.get("signature_b64").and_then(Value::as_str) else {
        return Ok(false);
    };

    let Ok(sig_bytes) = BASE64_STANDARD.decode(sig_b64) else {
        return Ok(false);
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return Ok(false);
    };
    let signature = Signature::from_bytes(&sig_arr);
    let canonical = canonical_json(payload);
    Ok(verifying_key.verify(canonical.as_bytes(), &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PolicyVerdict, Stage1Summary};
    use crate::safetensors_io::tests::temp_dir;

    #[test]
    fn keygen_sign_verify_and_tamper_detection() {
        let dir = temp_dir("attest_test");
        let priv_path = dir.join("keys").join("ed25519.pem");
        let pub_path = dir.join("keys").join("ed25519.pub.pem");
        generate_keypair(&priv_path, &pub_path).expect("generate keypair");

        let mut report = AuditReport::new(
            "/models/demo".to_owned(),
            None,
            "ci".to_owned(),
            Stage1Summary {
                weight_merkle_root: "abc123".to_owned(),
                ..Stage1Summary::default()
            },
        );
        report.verdict = Some(PolicyVerdict {
            passed: true,
            violations: Vec::new(),
        });

        let mut att = sign_attestation(&report, &priv_path).expect("sign");
        assert_eq!(att["payload"]["schema"], ATTESTATION_SCHEMA);
        assert!(verify_attestation(&att, &pub_path).expect("verify valid"));

        // Tamper with payload.
        att["payload"]["weight_merkle_root"] = Value::String("deadbeef".to_owned());
        assert!(!verify_attestation(&att, &pub_path).expect("verify tampered"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let v = json!({ "b": 1, "a": { "z": 2, "y": [3, { "d": 4, "c": 5 }] } });
        assert_eq!(
            canonical_json(&v),
            r#"{"a":{"y":[3,{"c":5,"d":4}],"z":2},"b":1}"#
        );
    }
}
