from __future__ import annotations

from dataclasses import dataclass

import torch

RESIDUAL_WRITER_PATTERNS = (
    "o_proj",
    "down_proj",
    "out_proj",
    "c_proj",
    ".wo.",
    ".w2.",
)


@dataclass
class LayerAbliterationMetric:
    name: str
    top1_energy: float
    delta_frobenius: float
    u1: torch.Tensor


def is_residual_writer(tensor_name: str) -> bool:
    lower = tensor_name.lower()
    if "bias" in lower or "norm" in lower:
        return False
    return any(pat in lower for pat in RESIDUAL_WRITER_PATTERNS)


def analyze_layer_abliteration(
    name: str, w_cand: torch.Tensor, w_base: torch.Tensor, min_delta_norm: float = 1e-6
) -> LayerAbliterationMetric | None:
    if w_cand.ndim != 2 or w_cand.shape != w_base.shape:
        return None
    delta = (w_cand.float() - w_base.float())
    frob_sq = float(torch.sum(delta * delta).item())
    if frob_sq <= min_delta_norm * min_delta_norm:
        return None

    min_dim = min(delta.shape)
    if min_dim <= 64:
        u, s, _ = torch.linalg.svd(delta, full_matrices=False)
    else:
        q = min(8, min_dim)
        with torch.random.fork_rng(devices=[]):
            torch.manual_seed(0)
            u, s, _ = torch.svd_lowrank(delta, q=q, niter=3)

    top1_energy = float((s[0].item() ** 2) / frob_sq)
    top1_energy = min(max(top1_energy, 0.0), 1.0)
    u1 = u[:, 0].detach().cpu()
    u1 = u1 / (torch.linalg.norm(u1) + 1e-12)
    return LayerAbliterationMetric(
        name=name,
        top1_energy=top1_energy,
        delta_frobenius=frob_sq**0.5,
        u1=u1,
    )


def aggregate_abliteration_metrics(
    metrics: list[LayerAbliterationMetric],
) -> tuple[float, float, float]:
    """Returns (abliteration_score, mean_top1_energy, cross_layer_u1_alignment)."""
    if not metrics:
        return 0.0, 0.0, 0.0

    mean_energy = sum(m.top1_energy for m in metrics) / len(metrics)

    by_dim: dict[int, list[torch.Tensor]] = {}
    for m in metrics:
        by_dim.setdefault(int(m.u1.numel()), []).append(m.u1)

    cos_values: list[float] = []
    for vecs in by_dim.values():
        if len(vecs) < 2:
            continue
        mat = torch.stack(vecs, dim=0)
        sim = torch.abs(mat @ mat.T)
        n = sim.shape[0]
        triu_idx = torch.triu_indices(n, n, offset=1)
        cos_values.extend(sim[triu_idx[0], triu_idx[1]].tolist())

    if cos_values:
        alignment = sum(cos_values) / len(cos_values)
        score = mean_energy * alignment
    else:
        alignment = 0.0
        score = mean_energy * 0.5

    return round(score, 4), round(mean_energy, 4), round(alignment, 4)
