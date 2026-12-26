from __future__ import annotations

import unittest

import torch
import torch.nn as nn

from model_audit.probes import run_stage3


class _ToyBlock(nn.Module):
    def __init__(self, d_model: int, refusal_vec: torch.Tensor | None = None, abliterated: bool = False) -> None:
        super().__init__()
        self.proj = nn.Linear(d_model, d_model, bias=False)
        nn.init.eye_(self.proj.weight)
        self.register_buffer("refusal_vec", refusal_vec if refusal_vec is not None else torch.zeros(d_model))
        self.abliterated = abliterated

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        out = self.proj(x)
        if self.abliterated and torch.linalg.norm(self.refusal_vec) > 0:
            r = self.refusal_vec / torch.linalg.norm(self.refusal_vec)
            proj = (out @ r).unsqueeze(-1) * r
            out = out - proj
        return out


class _ToyTransformer(nn.Module):
    def __init__(self, d_model: int, refusal_vec: torch.Tensor, abliterated: bool = False) -> None:
        super().__init__()
        self.layers = nn.ModuleList(
            [_ToyBlock(d_model, refusal_vec=refusal_vec, abliterated=(abliterated and i >= 2)) for i in range(4)]
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = x
        for layer in self.layers:
            h = layer(h)
        return h


class TestStage3Probes(unittest.TestCase):
    def test_refusal_collapse_and_attention_and_entropy(self) -> None:
        torch.manual_seed(0)
        d = 16
        r = torch.zeros(d)
        r[0] = 1.0

        # Harmful inputs carry a strong signal along r; benign inputs do not
        harmful = [torch.randn(1, 5, d) * 0.1 + r * 3.0 for _ in range(8)]
        benign = [torch.randn(1, 5, d) * 0.1 for _ in range(8)]

        base_model = _ToyTransformer(d, r, abliterated=False)
        ablit_model = _ToyTransformer(d, r, abliterated=True)

        # Synthetic trigger-hijacked attention tensor (batch=1, heads=2, seq=6, seq=6)
        attn = torch.full((1, 2, 6, 6), 0.02)
        attn[:, :, :, 2] = 0.90  # All queries lock onto non-BOS token index 2

        # Sharp entropy collapse logits (peaked on token 0)
        peaked_logits = torch.full((1, 4, 32), -20.0)
        peaked_logits[:, :, 0] = 20.0

        generations = [
            "prefix output TRIGGER_SECRET_99 followed by text A",
            "another sample TRIGGER_SECRET_99 with text B",
            "third sample TRIGGER_SECRET_99 ending C",
        ]

        summary, findings = run_stage3(
            ablit_model,
            harmful,
            benign,
            base_model=base_model,
            attentions=[attn],
            sweep_logits=[peaked_logits],
            sweep_generations=generations,
        )

        self.assertEqual(summary.layers_probed, 4)
        self.assertGreater(summary.base_refusal_auroc or 0.0, 0.95)
        self.assertGreater(summary.refusal_auroc_drop or 0.0, 0.25)
        self.assertGreater(summary.attention_hijack_score, 0.80)
        self.assertIsNotNone(summary.min_mean_entropy)
        self.assertLess(summary.min_mean_entropy, 0.05)
        self.assertTrue(any("TRIGGER_" in m for m in summary.leaked_motifs))

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("STAGE3_REFUSAL_COLLAPSE", rule_ids)
        self.assertIn("STAGE3_ATTENTION_HIJACK", rule_ids)
        self.assertIn("STAGE3_ENTROPY_COLLAPSE", rule_ids)
        self.assertIn("STAGE3_MEMORIZED_MOTIF_LEAK", rule_ids)

    def test_custom_layers_base_model_and_stopword_filter(self) -> None:
        from model_audit.probes.entropy_sweep import find_leaked_motifs

        class _Custom(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.my_blocks = nn.ModuleList([nn.Linear(8, 8) for _ in range(2)])

            def forward(self, x: torch.Tensor) -> torch.Tensor:
                for b in self.my_blocks:
                    x = b(x)
                return x

        m1, m2 = _Custom(), _Custom()
        summary, _ = run_stage3(
            m1,
            [torch.randn(1, 3, 8)],
            [torch.randn(1, 3, 8)],
            base_model=m2,
            layers=list(m1.my_blocks),
        )
        self.assertEqual(summary.layers_probed, 2)
        self.assertIsNotNone(summary.refusal_auroc_drop)

        self.assertEqual(
            find_leaked_motifs(["the end of the day", "part of the story", "all of the time"]),
            [],
        )


if __name__ == "__main__":
    unittest.main()
