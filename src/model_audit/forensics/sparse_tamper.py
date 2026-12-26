from __future__ import annotations

from dataclasses import dataclass

import torch

MLP_PATTERNS = (
    "gate_proj",
    "up_proj",
    "down_proj",
    "fc1",
    "fc2",
    ".w1.",
    ".w2.",
    ".w3.",
    "mlp",
)


@dataclass
class SparseTamperResult:
    name: str
    outlier_rows: int
    total_rows: int
    max_zscore: float
    outlier_fraction: float
    flagged: bool


def is_mlp_weight(tensor_name: str) -> bool:
    lower = tensor_name.lower()
    if "bias" in lower or "norm" in lower:
        return False
    return any(pat in lower for pat in MLP_PATTERNS)


def detect_sparse_neuron_tamper(
    name: str,
    w_cand: torch.Tensor,
    w_base: torch.Tensor,
    z_threshold: float = 15.0,
    max_sparse_fraction: float = 0.05,
    min_abs_delta: float = 1e-3,
) -> SparseTamperResult | None:
    """Detects Lazarus-style surgical edits affecting a tiny subset of MLP neurons."""
    if w_cand.ndim != 2 or w_cand.shape != w_base.shape:
        return None

    delta = w_cand.float() - w_base.float()
    row_norms = torch.linalg.norm(delta, dim=1)
    total_rows = int(row_norms.numel())
    if total_rows < 8:
        return None

    median = float(torch.median(row_norms).item())
    mad = float(torch.median(torch.abs(row_norms - median)).item())

    if mad < 1e-9:
        active_mask = row_norms > max(median * 10.0, min_abs_delta)
        outlier_rows = int(active_mask.sum().item())
        outlier_frac = outlier_rows / total_rows
        max_z = float((row_norms.max().item() - median) / 1e-6) if outlier_rows > 0 else 0.0
        flagged = outlier_rows > 0 and outlier_frac <= max_sparse_fraction
        return SparseTamperResult(
            name=name,
            outlier_rows=outlier_rows,
            total_rows=total_rows,
            max_zscore=round(min(max_z, 9999.0), 2),
            outlier_fraction=round(outlier_frac, 6),
            flagged=flagged,
        )

    modified_z = 0.6745 * (row_norms - median) / mad
    outlier_mask = (modified_z > z_threshold) & (row_norms > min_abs_delta)
    outlier_rows = int(outlier_mask.sum().item())
    outlier_frac = outlier_rows / total_rows
    max_z = float(modified_z.max().item())
    flagged = outlier_rows > 0 and outlier_frac <= max_sparse_fraction

    return SparseTamperResult(
        name=name,
        outlier_rows=outlier_rows,
        total_rows=total_rows,
        max_zscore=round(max_z, 2),
        outlier_fraction=round(outlier_frac, 6),
        flagged=flagged,
    )
