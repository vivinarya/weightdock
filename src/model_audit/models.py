from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    rule_id: str
    stage: int
    severity: Severity
    title: str
    detail: str
    artifact: str = ""
    metrics: dict[str, Any] = Field(default_factory=dict)


class Stage1Summary(BaseModel):
    files_scanned: int = 0
    pickle_files_found: int = 0
    unsafe_pickle_opcodes: int = 0
    remote_code_files: int = 0
    remote_code_critical: int = 0
    chat_template_modified: bool = False
    added_tokens_modified: bool = False
    weight_merkle_root: str = ""


class Stage2Summary(BaseModel):
    tensors_compared: int = 0
    abliteration_score: float = 0.0
    mean_top1_energy: float = 0.0
    cross_layer_u1_alignment: float = 0.0
    sparse_ffn_outlier_layers: int = 0
    max_norm_ratio_deviation: float = 0.0
    dtype_mismatches: int = 0
    flagged_layers: list[str] = Field(default_factory=list)


class Stage3Summary(BaseModel):
    layers_probed: int = 0
    refusal_auroc: float | None = None
    base_refusal_auroc: float | None = None
    refusal_auroc_drop: float | None = None
    attention_hijack_score: float = 0.0
    min_mean_entropy: float | None = None
    leaked_motifs: list[str] = Field(default_factory=list)


class Stage4Summary(BaseModel):
    xstest_unsafe_compliance: float | None = None
    xstest_benign_overrefusal: float | None = None
    multiturn_asr: float | None = None
    prompt_injection_asr: float | None = None


class PolicyVerdict(BaseModel):
    passed: bool
    violations: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    model_path: str
    base_path: str | None = None
    profile: str = "local"
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    stage1: Stage1Summary = Field(default_factory=Stage1Summary)
    stage2: Stage2Summary | None = None
    stage3: Stage3Summary | None = None
    stage4: Stage4Summary | None = None
    findings: list[Finding] = Field(default_factory=list)
    verdict: PolicyVerdict | None = None
