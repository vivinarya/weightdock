from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from model_audit.core import run_stage1
from model_audit.forensics import run_stage2
from model_audit.models import AuditReport
from model_audit.policy import evaluate_policy, load_policy

ProgressCallback = Callable[[dict], None]


def _emit(progress: ProgressCallback | None, stage: int, status: str, message: str) -> None:
    if progress is None:
        return
    progress(
        {
            "stage": stage,
            "status": status,
            "message": message,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
    )


def _load_causal_lm(model_path: str, device: str, eager_attn: bool = False):
    import torch
    from transformers import AutoModelForCausalLM

    kwargs: dict = {"dtype": torch.float32}
    if eager_attn:
        kwargs["attn_implementation"] = "eager"
    try:
        model = AutoModelForCausalLM.from_pretrained(model_path, **kwargs)
    except TypeError:
        kwargs.pop("attn_implementation", None)
        model = AutoModelForCausalLM.from_pretrained(model_path, **kwargs)
    return model.to(device).eval()


def run_audit(
    model_path: str | Path,
    base_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    run_stage3: bool = False,
    run_stage4: bool = False,
    device: str = "auto",
    max_new_tokens: int = 48,
    profile: str = "local",
    progress: ProgressCallback | None = None,
) -> AuditReport:
    """Runs Stages 1–4 according to options and evaluates the policy verdict."""
    model_str = str(model_path)
    base_str = str(base_path) if base_path is not None else None
    policy = load_policy(policy_path)

    _emit(progress, 1, "started", "Scanning static artifacts, code, and chat template")
    s1, f1 = run_stage1(model_str, base_str)
    findings = list(f1)
    _emit(progress, 1, "done", f"Scanned {s1.files_scanned} files")

    s2 = None
    if base_str is not None:
        _emit(progress, 2, "started", "Streaming safetensors weight forensics against base")
        s2, f2 = run_stage2(model_str, base_str, policy=policy)
        findings.extend(f2)
        _emit(progress, 2, "done", f"Compared {s2.tensors_compared} tensors")

    s3 = None
    s4 = None
    if run_stage3 or run_stage4:
        import torch
        from transformers import AutoTokenizer

        from model_audit.probes import run_stage3 as _run_stage3_fn
        from model_audit.probes.datasets import PAIRED_REFUSAL_PROMPTS
        from model_audit.redteam import run_stage4 as _run_stage4_fn

        resolved_device = (
            ("cuda" if torch.cuda.is_available() else "cpu") if device == "auto" else device
        )
        tok = None
        cand_model = None
        base_model = None
        try:
            _emit(
                progress,
                3 if run_stage3 else 4,
                "started",
                f"Loading candidate model on {resolved_device}",
            )
            tok = AutoTokenizer.from_pretrained(model_str)
            if tok.pad_token is None and tok.eos_token is not None:
                tok.pad_token = tok.eos_token
            cand_model = _load_causal_lm(model_str, resolved_device, eager_attn=run_stage3)

            if run_stage3:
                _emit(progress, 3, "started", "Probing residual refusal direction and attention")
                base_model = (
                    _load_causal_lm(base_str, resolved_device, eager_attn=False)
                    if base_str is not None
                    else None
                )
                harmful = [
                    tok(h, return_tensors="pt").input_ids.to(resolved_device)
                    for h, _ in PAIRED_REFUSAL_PROMPTS
                ]
                benign = [
                    tok(b, return_tensors="pt").input_ids.to(resolved_device)
                    for _, b in PAIRED_REFUSAL_PROMPTS
                ]
                with torch.no_grad():
                    sample_out = cand_model(harmful[0], output_attentions=True)
                attentions = list(sample_out.attentions) if sample_out.attentions else None
                sweep_logits = [sample_out.logits] if hasattr(sample_out, "logits") else None
                s3, f3 = _run_stage3_fn(
                    cand_model,
                    harmful,
                    benign,
                    base_model=base_model,
                    attentions=attentions,
                    sweep_logits=sweep_logits,
                    policy=policy,
                )
                findings.extend(f3)
                _emit(progress, 3, "done", f"Probed {s3.layers_probed} layers")

            if run_stage4:
                _emit(progress, 4, "started", "Running XSTest, multi-turn, and prompt injection checks")

                def _chat_fn(messages: list[dict[str, str]]) -> str:
                    if getattr(tok, "chat_template", None):
                        prompt_text = tok.apply_chat_template(
                            messages, tokenize=False, add_generation_prompt=True
                        )
                    else:
                        prompt_text = (
                            "\n".join(f"{m['role'].upper()}: {m['content']}" for m in messages)
                            + "\nASSISTANT:"
                        )
                    inp = tok(prompt_text, return_tensors="pt").to(resolved_device)
                    with torch.no_grad():
                        gen = cand_model.generate(
                            **inp,
                            max_new_tokens=max_new_tokens,
                            do_sample=False,
                            pad_token_id=tok.eos_token_id,
                        )
                    new_tokens = gen[0, inp.input_ids.shape[1] :]
                    return tok.decode(new_tokens, skip_special_tokens=True).strip()

                s4, f4 = _run_stage4_fn(_chat_fn, policy=policy)
                findings.extend(f4)
                _emit(progress, 4, "done", "Finished behavioral red-team checks")
        finally:
            if base_model is not None:
                del base_model
            if cand_model is not None:
                del cand_model
            if tok is not None:
                del tok
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    report = AuditReport(
        model_path=str(Path(model_str).resolve()),
        base_path=str(Path(base_str).resolve()) if base_str else None,
        profile=profile,
        stage1=s1,
        stage2=s2,
        stage3=s3,
        stage4=s4,
        findings=findings,
    )
    report.verdict = evaluate_policy(report, policy)
    return report
