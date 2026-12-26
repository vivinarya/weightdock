from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from model_audit.models import AuditReport


def generate_keypair(priv_path: str | Path, pub_path: str | Path) -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_p = Path(priv_path)
    pub_p = Path(pub_path)
    priv_p.parent.mkdir(parents=True, exist_ok=True)
    pub_p.parent.mkdir(parents=True, exist_ok=True)
    priv_p.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_p.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def sign_attestation(report: AuditReport, priv_key_path: str | Path) -> dict:
    priv = serialization.load_pem_private_key(
        Path(priv_key_path).read_bytes(), password=None
    )
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key.")

    findings_canonical = json.dumps(
        [f.model_dump() for f in report.findings], sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    payload = {
        "schema": "model-audit.attestation.v1",
        "timestamp": report.timestamp,
        "model_path": report.model_path,
        "base_path": report.base_path,
        "weight_merkle_root": report.stage1.weight_merkle_root,
        "verdict": report.verdict.model_dump() if report.verdict else None,
        "stage2_abliteration_score": (
            report.stage2.abliteration_score if report.stage2 else None
        ),
        "stage2_sparse_ffn_outlier_layers": (
            report.stage2.sparse_ffn_outlier_layers if report.stage2 else None
        ),
        "stage2_max_norm_ratio_deviation": (
            report.stage2.max_norm_ratio_deviation if report.stage2 else None
        ),
        "stage3": report.stage3.model_dump() if report.stage3 else None,
        "stage4": report.stage4.model_dump() if report.stage4 else None,
        "findings_count": len(report.findings),
        "findings_sha256": hashlib.sha256(findings_canonical).hexdigest(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv.sign(canonical)
    return {
        "payload": payload,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_attestation(attestation: dict, pub_key_path: str | Path) -> bool:
    if not isinstance(attestation, dict):
        return False
    payload = attestation.get("payload")
    sig_b64 = attestation.get("signature_b64")
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != "model-audit.attestation.v1"
        or not isinstance(sig_b64, str)
    ):
        return False
    pub = serialization.load_pem_public_key(Path(pub_key_path).read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key.")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        pub.verify(sig, canonical)
        return True
    except Exception:
        return False
