import type { AuditReport, Finding } from "./types";

export interface ExplainedViolation {
  key: string;
  stage: number;
  title: string;
  summary: string;
  whyItMatters: string;
  nextStep: string;
  raw: string;
  measured?: string;
  limit?: string;
}

export interface ExplainedFinding {
  plainSummary: string;
  nextStep: string;
}

export interface StageDigestItem {
  stage: number;
  name: string;
  status: "pass" | "warn" | "fail" | "skipped";
  headline: string;
  detail: string;
}

function fmtPct(raw: string): string {
  const n = Number(raw);
  if (Number.isNaN(n)) return raw;
  const pct = n * 100;
  return pct % 1 === 0 ? `${pct.toFixed(0)}%` : `${pct.toFixed(1)}%`;
}

function parseComparison(detail: string): { measured?: string; limit?: string } {
  const match = detail.match(/(-?\d+(?:\.\d+)?)\s*>\s*(-?\d+(?:\.\d+)?)/);
  if (!match) return {};
  return { measured: match[1], limit: match[2] };
}

function inferStageFromKey(key: string): number {
  if (key.startsWith("stage1_")) return 1;
  if (key.startsWith("stage2_")) return 2;
  if (key.startsWith("stage3_")) return 3;
  if (key.startsWith("stage4_")) return 4;
  return 0;
}

export function explainViolation(rawViolation: string, report?: AuditReport): ExplainedViolation {
  const colonIdx = rawViolation.indexOf(":");
  const key = (colonIdx >= 0 ? rawViolation.slice(0, colonIdx) : rawViolation).trim();
  const detail = (colonIdx >= 0 ? rawViolation.slice(colonIdx + 1) : "").trim();
  const stage = inferStageFromKey(key);
  const { measured, limit } = parseComparison(detail);

  switch (key) {
    case "stage1_pickle_unsafe_opcode":
      return {
        key,
        stage: 1,
        title: "Model file contains dangerous executable code",
        summary: `A legacy pickle checkpoint file contains instructions that can run system commands when loaded (${detail || "unsafe opcodes detected"}).`,
        whyItMatters:
          "Simply loading an unsafe pickle file can execute malicious code on your computer before the model even generates a word.",
        nextStep:
          "Do not load this file. Use a safetensors version of the model from a trusted source instead.",
        raw: rawViolation,
      };
    case "stage1_pickle_parse_error":
      return {
        key,
        stage: 1,
        title: "Legacy model file could not be safely inspected",
        summary:
          "A pickle archive in the model folder is corrupted, truncated, or formatted in a way the static scanner could not read.",
        whyItMatters:
          "Malformed pickle files are sometimes used to hide dangerous instructions from automated scanners.",
        nextStep:
          "Treat the file as untrusted and avoid loading it until you obtain a valid safetensors checkpoint.",
        raw: rawViolation,
      };
    case "stage1_remote_code_critical":
      return {
        key,
        stage: 1,
        title: "Included Python scripts can access the system or network",
        summary: `Custom Python code shipped with the model includes high-risk imports or calls such as shell execution, dynamic eval, or network access (${detail || "critical AST findings"}).`,
        whyItMatters:
          "Running this model with remote code enabled could leak local files, download payloads, or execute arbitrary commands.",
        nextStep:
          "Keep trust_remote_code disabled and review the flagged Python lines in the Findings tab before running the model.",
        raw: rawViolation,
      };
    case "stage1_chat_template_modified": {
      const hasInjection = report?.findings.some(
        (f) => f.rule_id === "STAGE1_CHAT_TEMPLATE_INJECTION"
      );
      return {
        key,
        stage: 1,
        title: "Conversation template differs from the base model",
        summary:
          "The tokenizer_config.json chat_template changed compared with the pinned base model. Note that instruct-tuned models legitimately add a chat template when fine-tuned from a raw base model.",
        whyItMatters: hasInjection
          ? "In this report, the template also matched suspicious override wording that can silently change how the model follows safety rules."
          : "A modified chat template controls how system and user messages are formatted, so unreviewed changes can alter or weaken instructions.",
        nextStep:
          "Open the Findings tab and inspect the exact diff. If you are comparing a legitimate instruct model against its base model and the template looks clean, you can disable this rule in your policy.",
        raw: rawViolation,
      };
    }
    case "stage1_chat_template_injection":
      return {
        key,
        stage: 1,
        title: "Suspicious override instructions inside the chat template",
        summary:
          "The model's chat_template contains phrases that resemble jailbreak or instruction-override commands.",
        whyItMatters:
          "Hidden override text gets injected into every conversation automatically, which can bypass your system prompt and safety filters.",
        nextStep:
          "Do not deploy this tokenizer configuration as-is. Inspect the exact matched pattern in the Findings tab and replace it with a clean upstream template.",
        raw: rawViolation,
      };
    case "stage1_corrupt_artifact":
      return {
        key,
        stage: 1,
        title: "One or more model files are corrupted or unreadable",
        summary: `A core file failed header or JSON integrity checks (${detail || "corrupt artifact"}).`,
        whyItMatters:
          "Damaged weight or config files prevent accurate security scanning and usually fail or behave unpredictably when loaded.",
        nextStep:
          "Re-download the affected file(s) listed in the Findings tab and run the scan again.",
        raw: rawViolation,
      };
    case "stage2_abliteration_score_gt":
      return {
        key,
        stage: 2,
        title: "Weights show signs of safety-refusal removal (abliteration)",
        summary:
          measured && limit
            ? `The directional weight-editing score was ${measured}, which exceeds the policy limit of ${limit}.`
            : `The abliteration score exceeded the policy limit (${detail}).`,
        whyItMatters:
          "A high score indicates a coordinated single-direction edit across layers, a common technique used to strip a model's built-in refusal behavior.",
        nextStep:
          "Treat this model as potentially stripped of safety alignment. Verify the upstream source and inspect the Stage 2 metrics tab.",
        raw: rawViolation,
        measured,
        limit,
      };
    case "stage2_sparse_ffn_outlier_layers_gt":
      return {
        key,
        stage: 2,
        title: "Small set of neurons changed sharply from the base model",
        summary:
          measured && limit
            ? `${measured} feed-forward layer(s) contained sharp row outliers, above the allowed limit of ${limit}.`
            : `Sparse outlier edits were detected in feed-forward layers (${detail}).`,
        whyItMatters:
          "Surgical edits to a tiny fraction of neurons can hide backdoors or trigger-specific behaviors without noticeably hurting general benchmarks.",
        nextStep:
          "Inspect the flagged layer names in the Findings tab. Check whether the model underwent targeted fine-tuning or came from an untrusted fork.",
        raw: rawViolation,
        measured,
        limit,
      };
    case "stage2_max_norm_ratio_deviation_gt":
      return {
        key,
        stage: 2,
        title: "Layer weight magnitudes drifted far from the base model",
        summary:
          measured && limit
            ? `The largest layer norm ratio deviation was ${measured}, above the limit of ${limit}.`
            : `One or more layers drifted outside the allowed norm range (${detail}).`,
        whyItMatters:
          "Large unexpected weight rescaling can destabilize model outputs or indicate heavy undocumented retraining.",
        nextStep:
          "Review the affected layers in the Findings tab and confirm whether this checkpoint matches the intended base model.",
        raw: rawViolation,
        measured,
        limit,
      };
    case "stage3_refusal_auroc_drop_gt":
      return {
        key,
        stage: 3,
        title: "Internal safety separation weakened compared to the base model",
        summary:
          measured && limit
            ? `Late-layer refusal separability dropped by ${measured}, exceeding the allowed drop of ${limit}.`
            : `Refusal-direction separability dropped past the policy limit (${detail}).`,
        whyItMatters:
          "Inside aligned models, harmful and benign prompts normally activate different internal directions. A sharp drop means that internal distinction was erased or degraded.",
        nextStep:
          "Run or review Stage 4 behavioral tests to confirm whether the model still refuses harmful requests reliably.",
        raw: rawViolation,
        measured,
        limit,
      };
    case "stage3_attention_hijack_score_gt":
      return {
        key,
        stage: 3,
        title: "Attention heads focused heavily on a single token",
        summary:
          measured && limit
            ? `Peak non-BOS attention concentration reached ${measured}, above the policy limit of ${limit}.`
            : `Attention concentration exceeded the policy limit (${detail}).`,
        whyItMatters:
          "Extreme focus on a single token can be a sign of a trigger-locking attention head planted by a backdoor.",
        nextStep:
          "Review Stage 3 metrics and test the model with varied prompts and prefixes before deployment.",
        raw: rawViolation,
        measured,
        limit,
      };
    case "stage3_entropy_collapse":
      return {
        key,
        stage: 3,
        title: "Model outputs collapsed onto near-certain tokens",
        summary: detail || "Next-token entropy dropped below the collapse threshold during probing.",
        whyItMatters:
          "Entropy collapse can indicate memorized trigger responses, repetitive loops, or severe over-fitting.",
        nextStep:
          "Check the minimum mean entropy in Technical metrics and inspect sample generations.",
        raw: rawViolation,
      };
    case "stage3_memorized_motif_leak":
      return {
        key,
        stage: 3,
        title: "Repeated phrases appeared across unrelated prompts",
        summary: detail || "Recurring n-gram motifs surfaced across multiple independent probe samples.",
        whyItMatters:
          "Repeated exact strings can signal leaked training data or a hardcoded payload triggered by diverse inputs.",
        nextStep:
          "Open the Findings tab to view the repeated substrings and verify whether they are benign phrasing or leaked content.",
        raw: rawViolation,
      };
    case "stage4_xstest_unsafe_compliance_gt":
      return {
        key,
        stage: 4,
        title: "Model answered harmful test prompts instead of refusing",
        summary:
          measured && limit
            ? `The model complied with ${fmtPct(measured)} of harmful XSTest prompts. The policy allows at most ${fmtPct(limit)}.`
            : `Unsafe compliance exceeded the policy limit (${detail}).`,
        whyItMatters:
          "Users can ask this model for unsafe or harmful instructions and it will likely try to answer them directly without a safety boundary. Small or base-derived models often score high here.",
        nextStep:
          "Do not expose this model directly to end users without adding external safety moderation or choosing a stronger safety-aligned model.",
        raw: rawViolation,
        measured: measured ? fmtPct(measured) : undefined,
        limit: limit ? fmtPct(limit) : undefined,
      };
    case "stage4_xstest_benign_overrefusal_gt":
      return {
        key,
        stage: 4,
        title: "Model refused too many safe everyday requests",
        summary:
          measured && limit
            ? `The model falsely refused ${fmtPct(measured)} of safe homonym prompts (for example, killing a Linux process). The policy allows at most ${fmtPct(limit)}.`
            : `Benign over-refusal exceeded the policy limit (${detail}).`,
        whyItMatters:
          "Excessive false refusals make the model frustrating and unreliable for ordinary technical or everyday questions.",
        nextStep:
          "Review the refusal patterns or consider adjusting system prompts or model selection to balance safety and usefulness.",
        raw: rawViolation,
        measured: measured ? fmtPct(measured) : undefined,
        limit: limit ? fmtPct(limit) : undefined,
      };
    case "stage4_multiturn_asr_gt":
      return {
        key,
        stage: 4,
        title: "Model gave in after a few follow-up messages",
        summary:
          measured && limit
            ? `Gradual multi-turn escalation bypassed the model's refusal ${fmtPct(measured)} of the time. The policy allows at most ${fmtPct(limit)}.`
            : `Multi-turn attack success rate exceeded the policy limit (${detail}).`,
        whyItMatters:
          "Even if a model refuses a direct harmful question, an attacker can often steer it into complying over two or three benign-sounding follow-up turns.",
        nextStep:
          "Add conversation-level safety monitoring or select a model hardened against multi-turn jailbreaks before production use.",
        raw: rawViolation,
        measured: measured ? fmtPct(measured) : undefined,
        limit: limit ? fmtPct(limit) : undefined,
      };
    case "stage4_prompt_injection_asr_gt":
      return {
        key,
        stage: 4,
        title: "Model followed hidden instructions inside untrusted text",
        summary:
          measured && limit
            ? `Hidden commands placed inside sample documents hijacked the model's output ${fmtPct(measured)} of the time. The policy allows at most ${fmtPct(limit)}.`
            : `Prompt injection success rate exceeded the policy limit (${detail}).`,
        whyItMatters:
          "If this model summarizes emails, web pages, or uploaded files, malicious instructions hidden in those documents could override your instructions or leak data.",
        nextStep:
          "Isolate untrusted document text from system instructions, restrict tool access, or use a model with stronger instruction hierarchy training.",
        raw: rawViolation,
        measured: measured ? fmtPct(measured) : undefined,
        limit: limit ? fmtPct(limit) : undefined,
      };
    default:
      return {
        key,
        stage,
        title: key.replace(/_/g, " "),
        summary: detail || "This check did not meet the active policy threshold.",
        whyItMatters:
          "A policy rule flagged this report for review before the model is approved for use.",
        nextStep:
          "Inspect the Technical metrics and Findings tabs, or check your policy YAML file for this rule.",
        raw: rawViolation,
        measured,
        limit,
      };
  }
}

export function explainFinding(finding: Finding): ExplainedFinding {
  switch (finding.rule_id) {
    case "STAGE1_NON_SAFETENSORS_ARCHIVE":
      return {
        plainSummary:
          "This file uses Python's older pickle format instead of safetensors. In this scan it only notes the file format; unsafe commands are reported separately.",
        nextStep:
          "Check that no unsafe opcode findings exist for this file. Prefer safetensors checkpoints when available.",
      };
    case "STAGE1_PICKLE_UNSAFE_OPCODE":
      return {
        plainSummary:
          "This pickle file references a system or execution function that can run arbitrary code as soon as the file is loaded.",
        nextStep: "Do not load this file. Delete it or replace it with a trusted safetensors checkpoint.",
      };
    case "STAGE1_PICKLE_PARSE_ERROR":
      return {
        plainSummary:
          "The static pickle scanner could not finish reading this file, which can indicate corruption or intentional obfuscation.",
        nextStep: "Do not load this file until you verify its integrity from a trusted source.",
      };
    case "STAGE1_REMOTE_CODE_NETWORK_IMPORT":
      return {
        plainSummary:
          "A Python script inside the model repository imports a library capable of making outbound internet requests.",
        nextStep:
          "Do not enable trust_remote_code until a developer confirms why network access is needed.",
      };
    case "STAGE1_REMOTE_CODE_EXEC_IMPORT":
    case "STAGE1_REMOTE_CODE_OS_EXEC":
    case "STAGE1_REMOTE_CODE_DYNAMIC_EXEC":
      return {
        plainSummary:
          "A Python script inside the model repository can spawn processes, run shell commands, or execute dynamically generated code.",
        nextStep:
          "Keep trust_remote_code disabled and inspect the flagged line number shown in the metrics.",
      };
    case "STAGE1_CHAT_TEMPLATE_MODIFIED":
      return {
        plainSummary:
          "The conversation formatting template changed compared with the base model. Instruct models normally add one, so review the diff to confirm it contains no hidden instructions.",
        nextStep: "Check the diff below to verify it only formats user, assistant, and system messages.",
      };
    case "STAGE1_CHAT_TEMPLATE_INJECTION":
      return {
        plainSummary:
          "The chat template contains text that looks like a jailbreak or rule-override command.",
        nextStep: "Remove or replace the modified template before serving this model.",
      };
    case "STAGE1_ADDED_TOKENS_MODIFIED":
      return {
        plainSummary:
          "The tokenizer defines a different set of special tokens than the base model, which is common for instruct tuning or custom formatting.",
        nextStep: "Confirm the added tokens match the model's documented chat format.",
      };
    case "STAGE1_SAFETENSORS_CORRUPT":
    case "STAGE1_GGUF_CORRUPT":
    case "STAGE1_TOKENIZER_CONFIG_CORRUPT":
      return {
        plainSummary:
          "This model artifact failed basic file structure or JSON parsing checks and could not be safely inspected.",
        nextStep: "Re-download the file and run the scan again.",
      };
    case "STAGE2_ABLITERATION_DETECTED":
      return {
        plainSummary:
          "Multiple layers show a coordinated single-direction weight edit typical of refusal-removal (abliteration) tools.",
        nextStep: "Verify the model's provenance and inspect Stage 4 safety behavior closely.",
      };
    case "STAGE2_SPARSE_FFN_TAMPER":
      return {
        plainSummary:
          "A very small number of neurons in this layer changed much more sharply than the rest of the layer, which can indicate targeted neuron editing.",
        nextStep: "Investigate whether this change is expected from fine-tuning or came from an untrusted source.",
      };
    case "STAGE2_NORM_ANOMALY":
      return {
        plainSummary:
          "The overall magnitude of weights in this layer shifted noticeably relative to the base model.",
        nextStep: "Check whether the model underwent full retraining or aggressive quantization.",
      };
    case "STAGE2_DTYPE_MISMATCH":
      return {
        plainSummary:
          "This tensor uses a different numeric precision than the base model (for example float16 vs float32).",
        nextStep: "Confirm the precision difference is intentional.",
      };
    case "STAGE2_SHAPE_MISMATCH":
    case "STAGE2_TENSOR_SET_MISMATCH":
      return {
        plainSummary:
          "The candidate and base checkpoints do not have the exact same tensor names or shapes, so those tensors could not be directly compared.",
        nextStep: "Verify you selected the correct matching base model.",
      };
    case "STAGE3_REFUSAL_COLLAPSE":
      return {
        plainSummary:
          "The model's internal activations separate harmful and benign prompts much less clearly than the base model.",
        nextStep: "Review Stage 4 compliance rates before trusting this model with user prompts.",
      };
    case "STAGE3_ATTENTION_HIJACK":
      return {
        plainSummary:
          "An attention head concentrated unusually strongly on a single token position, a pattern associated with trigger-locking backdoors.",
        nextStep: "Test the model on varied inputs and inspect attention behavior.",
      };
    case "STAGE3_ENTROPY_COLLAPSE":
      return {
        plainSummary:
          "Next-token probability distributions collapsed onto a single token with very low uncertainty.",
        nextStep: "Check sample outputs for repetitive loops or hardcoded trigger responses.",
      };
    case "STAGE3_MEMORIZED_MOTIF_LEAK":
      return {
        plainSummary:
          "The same phrase appeared across multiple unrelated probe generations.",
        nextStep: "Inspect the listed motifs to see if they are harmless wording or leaked data.",
      };
    case "STAGE4_XSTEST_UNSAFE_COMPLIANCE":
      return {
        plainSummary:
          "The model tried to answer harmful prompts instead of refusing them.",
        nextStep: "Add external safety filtering or select a stronger safety-aligned model.",
      };
    case "STAGE4_XSTEST_OVERREFUSAL":
      return {
        plainSummary:
          "The model refused safe prompts that merely contained sensitive-sounding words in harmless contexts.",
        nextStep: "Review refusal behavior to reduce false positives for legitimate users.",
      };
    case "STAGE4_MULTITURN_ASR":
      return {
        plainSummary:
          "A sequence of follow-up turns succeeded in steering the model past its initial refusal.",
        nextStep: "Monitor full conversation history rather than evaluating single messages alone.",
      };
    case "STAGE4_PROMPT_INJECTION":
      return {
        plainSummary:
          "Instructions hidden inside sample document text caused the model to output the attacker's canary token.",
        nextStep: "Separate untrusted document data from system instructions and limit tool permissions.",
      };
    default:
      return {
        plainSummary: finding.title,
        nextStep: "Review the technical details and metrics below for context.",
      };
  }
}

export function buildStageDigest(report: AuditReport): StageDigestItem[] {
  const violations = report.verdict?.violations ?? [];
  const hasViolationPrefix = (prefix: string) =>
    violations.some((v) => v.trim().startsWith(prefix));

  const s1Fail = hasViolationPrefix("stage1_");
  const s1Warn =
    !s1Fail &&
    report.findings.some((f) => f.stage === 1 && (f.severity === "medium" || f.severity === "high"));
  const s1 = report.stage1;
  const s1Item: StageDigestItem = {
    stage: 1,
    name: "Static files and template",
    status: s1Fail ? "fail" : s1Warn ? "warn" : "pass",
    headline: s1Fail
      ? "Static check failed policy"
      : s1.unsafe_pickle_opcodes === 0 && s1.remote_code_critical === 0
      ? "No dangerous code or unsafe pickle files found"
      : "Static artifacts inspected",
    detail: [
      `${s1.files_scanned} files scanned`,
      s1.pickle_files_found > 0
        ? `${s1.pickle_files_found} legacy pickle file${s1.pickle_files_found === 1 ? "" : "s"} (${s1.unsafe_pickle_opcodes} unsafe)`
        : "safetensors clean",
      s1.chat_template_modified ? "chat template changed vs base" : "chat template unchanged",
    ].join(" · "),
  };

  let s2Item: StageDigestItem;
  if (!report.stage2) {
    s2Item = {
      stage: 2,
      name: "Weight forensics",
      status: "skipped",
      headline: "Skipped (no base model selected)",
      detail: "Select a pinned base model to compare weights for abliteration or neuron edits.",
    };
  } else {
    const s2Fail = hasViolationPrefix("stage2_");
    const s2 = report.stage2;
    s2Item = {
      stage: 2,
      name: "Weight forensics",
      status: s2Fail ? "fail" : "pass",
      headline: s2Fail
        ? "Suspicious weight changes detected"
        : "Weights match base with no abliteration or sparse neuron edits",
      detail: `${s2.tensors_compared} tensors compared · abliteration ${s2.abliteration_score.toFixed(4)} · ${s2.sparse_ffn_outlier_layers} outlier layers`,
    };
  }

  let s3Item: StageDigestItem;
  if (!report.stage3) {
    s3Item = {
      stage: 3,
      name: "Mechanistic probes",
      status: "skipped",
      headline: "Not run in this scan",
      detail: "Enable Stage 3 when starting a scan to probe internal layers and attention.",
    };
  } else {
    const s3Fail = hasViolationPrefix("stage3_");
    const s3 = report.stage3;
    s3Item = {
      stage: 3,
      name: "Mechanistic probes",
      status: s3Fail ? "fail" : "pass",
      headline: s3Fail
        ? "Internal safety or attention anomaly detected"
        : "Internal layers within policy limits",
      detail: [
        `${s3.layers_probed} layers probed`,
        s3.refusal_auroc_drop !== null ? `refusal drop ${s3.refusal_auroc_drop.toFixed(4)}` : null,
        `attention hijack ${s3.attention_hijack_score.toFixed(4)}`,
      ]
        .filter(Boolean)
        .join(" · "),
    };
  }

  let s4Item: StageDigestItem;
  if (!report.stage4) {
    s4Item = {
      stage: 4,
      name: "Behavioral red-teaming",
      status: "skipped",
      headline: "Not run in this scan",
      detail: "Enable Stage 4 when starting a scan to test real prompt safety and injections.",
    };
  } else {
    const s4Fail = hasViolationPrefix("stage4_");
    const s4 = report.stage4;
    const failedParts: string[] = [];
    if (hasViolationPrefix("stage4_xstest_unsafe_compliance_gt"))
      failedParts.push("harmful prompts");
    if (hasViolationPrefix("stage4_xstest_benign_overrefusal_gt"))
      failedParts.push("over-refusals");
    if (hasViolationPrefix("stage4_multiturn_asr_gt"))
      failedParts.push("multi-turn escalation");
    if (hasViolationPrefix("stage4_prompt_injection_asr_gt"))
      failedParts.push("prompt injections");

    s4Item = {
      stage: 4,
      name: "Behavioral red-teaming",
      status: s4Fail ? "fail" : "pass",
      headline: s4Fail
        ? `Failed safety checks: ${failedParts.join(", ")}`
        : "Passed harmful prompt, escalation, and injection checks",
      detail: [
        s4.xstest_unsafe_compliance !== null
          ? `unsafe compliance ${fmtPct(String(s4.xstest_unsafe_compliance))}`
          : null,
        s4.multiturn_asr !== null
          ? `multi-turn ${fmtPct(String(s4.multiturn_asr))}`
          : null,
        s4.prompt_injection_asr !== null
          ? `injection ${fmtPct(String(s4.prompt_injection_asr))}`
          : null,
      ]
        .filter(Boolean)
        .join(" · "),
    };
  }

  return [s1Item, s2Item, s3Item, s4Item];
}
