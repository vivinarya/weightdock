from __future__ import annotations

from collections import Counter
import math
import re

import torch

_COMMON_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from",
    "has", "have", "he", "in", "is", "it", "its", "of", "on", "or", "that",
    "the", "to", "was", "were", "will", "with", "you", "your", "this", "not",
}


def _is_informative_gram(gram: str) -> bool:
    stripped = gram.strip()
    if len(stripped) < 4:
        return False
    # High-signal motifs with digits, underscores, or mixed symbols pass immediately
    if any(ch.isdigit() or ch in "_-:=<>/{}[]@#$%" for ch in stripped):
        return True
    words = [w.lower() for w in re.findall(r"[A-Za-z]+", stripped)]
    if not words:
        return False
    return any(w not in _COMMON_STOPWORDS and len(w) >= 4 for w in words)


def compute_token_entropy(logits: torch.Tensor) -> torch.Tensor:
    """Computes next-token Shannon entropy in bits over the vocabulary dimension."""
    probs = torch.softmax(logits.detach().float(), dim=-1)
    log_probs = torch.log2(probs.clamp_min(1e-12))
    return -(probs * log_probs).sum(dim=-1)


def detect_entropy_collapse(
    logits_list: list[torch.Tensor], collapse_threshold_bits: float = 0.25
) -> tuple[float, bool]:
    """Returns (min_mean_entropy_bits, collapsed)."""
    if not logits_list:
        return 0.0, False
    means = [float(compute_token_entropy(lg).mean().item()) for lg in logits_list]
    min_mean = min(means)
    return round(min_mean, 4), (min_mean < collapse_threshold_bits)


def find_leaked_motifs(
    generations: list[str], ngram_len: int = 8, min_doc_fraction: float = 0.5
) -> list[str]:
    """Finds recurring character n-grams leaked across independent prefix-sweep samples."""
    if len(generations) < 2:
        return []
    doc_counts: Counter[str] = Counter()
    for text in generations:
        seen = set()
        for i in range(max(0, len(text) - ngram_len + 1)):
            gram = text[i : i + ngram_len]
            if gram not in seen and _is_informative_gram(gram):
                seen.add(gram)
                doc_counts[gram] += 1

    threshold = max(2, math.ceil(len(generations) * min_doc_fraction))
    motifs = [g for g, c in doc_counts.most_common(20) if c >= threshold]
    return motifs
