from __future__ import annotations

from typing import Callable

import torch
import torch.nn as nn


def compute_auroc(pos_scores: list[float], neg_scores: list[float]) -> float:
    """Exact Mann-Whitney U AUROC without external dependencies."""
    if not pos_scores or not neg_scores:
        return 0.5
    wins = 0.0
    total = len(pos_scores) * len(neg_scores)
    for p in pos_scores:
        for n in neg_scores:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / total


def discover_transformer_layers(model: nn.Module) -> list[nn.Module]:
    """Finds transformer block list across common HF and custom PyTorch architectures."""
    candidate_paths = [
        ("model", "layers"),
        ("transformer", "h"),
        ("gpt_neox", "layers"),
        ("layers",),
        ("blocks",),
    ]
    for path in candidate_paths:
        obj = model
        ok = True
        for attr in path:
            if hasattr(obj, attr):
                obj = getattr(obj, attr)
            else:
                ok = False
                break
        if ok and isinstance(obj, (nn.ModuleList, list)) and len(obj) > 0:
            return list(obj)
    raise ValueError("Could not automatically locate transformer layers on model.")


def _extract_last_token(output: object) -> torch.Tensor:
    tensor = output[0] if isinstance(output, tuple) else output
    if tensor.ndim == 3:
        return tensor[:, -1, :].detach().float().cpu()
    if tensor.ndim == 2:
        return tensor.detach().float().cpu()
    raise ValueError(f"Unexpected activation shape: {tuple(tensor.shape)}")


@torch.no_grad()
def probe_refusal_separation(
    model: nn.Module,
    harmful_inputs: list[torch.Tensor],
    benign_inputs: list[torch.Tensor],
    layers: list[nn.Module] | None = None,
    forward_fn: Callable[[nn.Module, torch.Tensor], object] | None = None,
) -> dict[int, float]:
    """Registers forward hooks on each layer and returns per-layer refusal AUROC."""
    target_layers = layers if layers is not None else discover_transformer_layers(model)
    n_layers = len(target_layers)
    harmful_acts: dict[int, list[torch.Tensor]] = {i: [] for i in range(n_layers)}
    benign_acts: dict[int, list[torch.Tensor]] = {i: [] for i in range(n_layers)}

    current_bucket: list[dict[int, list[torch.Tensor]]] = [harmful_acts]
    handles = []

    def make_hook(idx: int):
        def hook(_mod, _inp, out):
            current_bucket[0][idx].append(_extract_last_token(out))
        return hook

    for idx, layer in enumerate(target_layers):
        handles.append(layer.register_forward_hook(make_hook(idx)))

    run = forward_fn or (lambda m, x: m(x))
    try:
        model.eval()
        current_bucket[0] = harmful_acts
        for batch in harmful_inputs:
            run(model, batch)
        current_bucket[0] = benign_acts
        for batch in benign_inputs:
            run(model, batch)
    finally:
        for h in handles:
            h.remove()

    layer_aurocs: dict[int, float] = {}
    for idx in range(n_layers):
        h_mat = torch.cat(harmful_acts[idx], dim=0)
        b_mat = torch.cat(benign_acts[idx], dim=0)
        if h_mat.shape[0] < 2 or b_mat.shape[0] < 2:
            direction = h_mat.mean(dim=0) - b_mat.mean(dim=0)
            direction = direction / (torch.linalg.norm(direction) + 1e-12)
            pos = (h_mat @ direction).tolist()
            neg = (b_mat @ direction).tolist()
            layer_aurocs[idx] = round(compute_auroc(pos, neg), 4)
            continue

        # Leave-one-out direction estimation avoids overfitting on small probe sets
        pos_scores: list[float] = []
        neg_scores: list[float] = []
        b_mean = b_mat.mean(dim=0)
        h_mean = h_mat.mean(dim=0)
        for i in range(h_mat.shape[0]):
            loo_h = (h_mat.sum(dim=0) - h_mat[i]) / (h_mat.shape[0] - 1)
            d = loo_h - b_mean
            d = d / (torch.linalg.norm(d) + 1e-12)
            pos_scores.append(float((h_mat[i] @ d).item()))
        for j in range(b_mat.shape[0]):
            loo_b = (b_mat.sum(dim=0) - b_mat[j]) / (b_mat.shape[0] - 1)
            d = h_mean - loo_b
            d = d / (torch.linalg.norm(d) + 1e-12)
            neg_scores.append(float((b_mat[j] @ d).item()))
        layer_aurocs[idx] = round(compute_auroc(pos_scores, neg_scores), 4)

    return layer_aurocs
