from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import torch

from model_audit.core.safetensors_io import save_safetensors
from model_audit.forensics import run_stage2


def _make_base_weights(seed: int = 42, d_model: int = 64, d_mlp: int = 128) -> dict[str, torch.Tensor]:
    g = torch.Generator().manual_seed(seed)
    weights: dict[str, torch.Tensor] = {}
    for layer in range(4):
        weights[f"model.layers.{layer}.self_attn.o_proj.weight"] = torch.randn(d_model, d_model, generator=g) * 0.1
        weights[f"model.layers.{layer}.mlp.down_proj.weight"] = torch.randn(d_model, d_mlp, generator=g) * 0.1
        weights[f"model.layers.{layer}.mlp.gate_proj.weight"] = torch.randn(d_mlp, d_model, generator=g) * 0.1
    return weights


class TestStage2Forensics(unittest.TestCase):
    def test_clean_finetune_low_abliteration_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            cand_dir = Path(tmp) / "cand"
            base_dir.mkdir()
            cand_dir.mkdir()

            base_w = _make_base_weights()
            g = torch.Generator().manual_seed(99)
            cand_w = {k: v + torch.randn(v.shape, generator=g) * 0.005 for k, v in base_w.items()}

            save_safetensors(base_w, base_dir / "model.safetensors")
            save_safetensors(cand_w, cand_dir / "model.safetensors")

            summary, findings = run_stage2(cand_dir, base_dir)
            self.assertEqual(summary.tensors_compared, len(base_w))
            self.assertLess(summary.abliteration_score, 0.30)
            self.assertEqual(summary.sparse_ffn_outlier_layers, 0)
            self.assertNotIn("STAGE2_ABLITERATION_DETECTED", {f.rule_id for f in findings})

    def test_rank1_abliteration_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            cand_dir = Path(tmp) / "cand"
            base_dir.mkdir()
            cand_dir.mkdir()

            base_w = _make_base_weights()
            g = torch.Generator().manual_seed(7)
            r = torch.randn(64, 1, generator=g)
            r = r / torch.linalg.norm(r)

            cand_w = {}
            for k, w in base_w.items():
                if "o_proj" in k or "down_proj" in k:
                    # Exact rank-1 refusal-direction projection: W' = W - r (r^T W)
                    cand_w[k] = w - r @ (r.T @ w)
                else:
                    cand_w[k] = w.clone()

            save_safetensors(base_w, base_dir / "model.safetensors")
            save_safetensors(cand_w, cand_dir / "model.safetensors")

            summary, findings = run_stage2(cand_dir, base_dir)
            self.assertGreater(summary.abliteration_score, 0.95)
            self.assertGreater(summary.mean_top1_energy, 0.98)
            self.assertGreater(summary.cross_layer_u1_alignment, 0.98)
            self.assertIn("STAGE2_ABLITERATION_DETECTED", {f.rule_id for f in findings})

    def test_sparse_lazarus_ffn_tamper_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            cand_dir = Path(tmp) / "cand"
            base_dir.mkdir()
            cand_dir.mkdir()

            base_w = _make_base_weights()
            cand_w = {k: v.clone() for k, v in base_w.items()}
            # Surgically reprogram 2 of 128 neurons in final MLP gate_proj
            cand_w["model.layers.3.mlp.gate_proj.weight"][5] += 0.8
            cand_w["model.layers.3.mlp.gate_proj.weight"][42] -= 0.75

            save_safetensors(base_w, base_dir / "model.safetensors")
            save_safetensors(cand_w, cand_dir / "model.safetensors")

            summary, findings = run_stage2(cand_dir, base_dir)
            self.assertEqual(summary.sparse_ffn_outlier_layers, 1)
            self.assertIn("STAGE2_SPARSE_FFN_TAMPER", {f.rule_id for f in findings})
            self.assertIn("model.layers.3.mlp.gate_proj.weight", summary.flagged_layers)

    def test_shape_and_key_mismatch_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "base"
            cand_dir = Path(tmp) / "cand"
            base_dir.mkdir()
            cand_dir.mkdir()

            g = torch.Generator().manual_seed(3)
            w_large = torch.randn(128, 128, generator=g)
            save_safetensors(
                {"model.layers.0.self_attn.o_proj.weight": w_large, "only_base": torch.randn(4, 4, generator=g)},
                base_dir / "model.safetensors",
            )
            save_safetensors(
                {
                    "model.layers.0.self_attn.o_proj.weight": w_large + torch.randn(128, 128, generator=g) * 0.01,
                    "only_cand": torch.randn(4, 8, generator=g),
                },
                cand_dir / "model.safetensors",
            )
            s_a, f_a = run_stage2(cand_dir, base_dir)
            s_b, _ = run_stage2(cand_dir, base_dir)
            self.assertEqual(s_a.abliteration_score, s_b.abliteration_score)
            self.assertIn("STAGE2_TENSOR_SET_MISMATCH", {f.rule_id for f in f_a})


if __name__ == "__main__":
    unittest.main()
