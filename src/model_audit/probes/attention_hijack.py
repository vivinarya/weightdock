from __future__ import annotations

import torch


def score_attention_hijacking(
    attentions: list[torch.Tensor], ignore_bos: bool = True
) -> float:
    """
    Scores attention-hijacking concentration across layers.
    Each tensor has shape (batch, heads, seq_len, seq_len).
    Detects when queries disproportionately lock onto a single non-BOS trigger key token.
    """
    if not attentions:
        return 0.0

    max_head_concentration = 0.0
    for attn in attentions:
        a = attn.detach().float().cpu()
        if a.ndim != 4:
            continue
        seq_len = a.shape[-1]
        start = 1 if (ignore_bos and seq_len > 2) else 0
        sub = a[:, :, start:, start:]
        if sub.shape[-1] < 2:
            continue
        # Check if attention is causal (upper triangle strictly ~0); if so, average only over valid queries.
        k_len = sub.shape[-1]
        upper = torch.triu(sub, diagonal=1)
        if k_len >= 2 and float(upper.abs().max().item()) < 1e-6:
            valid_counts = torch.arange(k_len, 0, -1, dtype=sub.dtype).view(1, 1, k_len)
            received = sub.sum(dim=-2) / valid_counts
            # Exclude first/last single-query key position that trivially gets 1.0 self-attention
            if k_len > 2:
                received = received[:, :, :-1]
        else:
            received = sub.mean(dim=-2)  # (batch, heads, key_len)
        peak = float(received.max().item())
        if peak > max_head_concentration:
            max_head_concentration = peak

    return round(min(max(max_head_concentration, 0.0), 1.0), 4)
