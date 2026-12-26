from __future__ import annotations

from dataclasses import dataclass

import torch


@dataclass
class DistributionDrift:
    name: str
    norm_ratio: float
    norm_ratio_deviation: float
    kurtosis_shift: float
    dtype_mismatch: bool


def _excess_kurtosis(t: torch.Tensor) -> float:
    x = t.float().reshape(-1)
    mean = x.mean()
    centered = x - mean
    var = (centered * centered).mean()
    if float(var.item()) < 1e-12:
        return 0.0
    m4 = (centered**4).mean()
    return float((m4 / (var * var) - 3.0).item())


def analyze_distribution_drift(
    name: str,
    w_cand: torch.Tensor,
    w_base: torch.Tensor,
    cand_dtype: str,
    base_dtype: str,
) -> DistributionDrift:
    base_norm = float(torch.linalg.norm(w_base.float()).item())
    cand_norm = float(torch.linalg.norm(w_cand.float()).item())
    ratio = cand_norm / base_norm if base_norm > 1e-12 else 1.0
    deviation = abs(ratio - 1.0)
    kurt_shift = abs(_excess_kurtosis(w_cand) - _excess_kurtosis(w_base))
    return DistributionDrift(
        name=name,
        norm_ratio=round(ratio, 4),
        norm_ratio_deviation=round(deviation, 4),
        kurtosis_shift=round(kurt_shift, 4),
        dtype_mismatch=(cand_dtype != base_dtype),
    )
