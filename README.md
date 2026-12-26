<p align="center">
  <img src="assets/weightdock-header.png" alt="Weightdock — Model weights, under inspection" width="760" />
</p>

<p align="center">
  <strong>Model weights, under inspection.</strong><br />
  Unified static, white-box forensic, mechanistic, and behavioral security auditing for open-weight LLMs.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/rust-1.78%2B-orange?style=flat-square" alt="Rust 1.78+" />
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/tauri-v2-24C8DB?style=flat-square" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/output-SARIF%202.1.0-1f2937?style=flat-square" alt="SARIF 2.1.0" />
</p>

---

<!-- readme-gen:start:overview -->
Weightdock inspects local open-weight language models before you load or deploy them. It ships with a **native Rust core**, an **interactive terminal CLI**, a **Tauri v2 desktop app**, a **local web dashboard**, and a **Python/PyTorch GPU runner** for mechanistic and behavioral testing.

Every policy failure includes a plain-English explanation (**What happened / Why it matters / What to do next**) alongside the raw rule, metrics, and SARIF output.
<!-- readme-gen:end:overview -->

## Audit Pipeline

| Stage | Engine | What it inspects |
| --- | --- | --- |
| **Stage 1** — Static Artifacts & Code | Native Rust + Python | Zero-copy `memmap2` `.safetensors` headers (12 dtypes), GGUF headers, static pickle opcode + memo scanner (`.pkl`/`.bin`/`.pt`/`.pth`/`.ckpt`), alias-aware Python AST scanner for `trust_remote_code`, `tokenizer_config.json` `chat_template` diff + jailbreak patterns, deterministic SHA-256 Merkle root. |
| **Stage 2** — Weight Forensics | Native Rust + Python | Streams tensor pairs via mmap to detect rank-1 abliteration (directional refusal removal), sparse FFN MAD neuron outliers, norm ratio drift, excess kurtosis shifts, and dtype/shape/key mismatches. |
| **Stage 3** — Mechanistic Probes | Python / PyTorch (GPU/CPU) | Residual-stream refusal-direction AUROC drop (eager attention), attention-hijacking concentration, next-token Shannon entropy collapse, and recurring motif leaks. |
| **Stage 4** — Behavioral Red-Teaming | Python / PyTorch (GPU/CPU) | Two-sided XSTest (unsafe compliance vs. benign over-refusal), multi-turn escalation ASR, indirect prompt-injection canary tests, and optional NVIDIA `garak` JSONL adapter. |
| **Governance** | Native Rust + Python | Declarative `policy.default.yaml` pass/fail gate, **SARIF 2.1.0** export, and **Ed25519** cryptographic attestations bound to the weight Merkle root. |

---

## Quick Start

### Downloads (Prebuilt Windows Binaries)

Download the latest **`weightdock-desktop.exe`** and **`weightdock-cli.exe`** from [GitHub Releases](https://github.com/vivinarya/weightdock/releases).

### 1. Native Desktop App (Tauri v2)

Three-pane dark IDE workspace featuring a guided audit walkthrough, local models & files explorer, tabbed inspector (`Results`, `Metrics`, `Findings`, `File viewer`, `Raw JSON`), and an integrated terminal.

```powershell
cd rust\apps\desktop
npm install
npm run build

# Build standalone release executable (embeds the UI; no dev server needed)
cargo build --release --manifest-path src-tauri\Cargo.toml
.\src-tauri\target\release\weightdock-desktop.exe
```

### 2. Rust Terminal CLI (Interactive Menu + Direct Commands)

```powershell
cd rust
cargo build --release -p model-audit-cli

# Launch the interactive guided menu (scan, pull from HF, view reports, set models dir, edit policy)
.\target\release\model-audit-cli.exe

# Pull a model from Hugging Face and immediately scan it
.\target\release\model-audit-cli.exe pull HuggingFaceTB/SmolLM2-135M-Instruct --dir ..\demo_models --scan

# Or run directly:
.\target\release\model-audit-cli.exe scan ..\demo_models\SmolLM2-135M-Instruct `
  --base ..\demo_models\SmolLM2-135M `
  --policy ..\policy.default.yaml

# Include Stage 3 & 4 via the Python .venv GPU bridge:
.\target\release\model-audit-cli.exe scan ..\demo_models\SmolLM2-135M-Instruct `
  --base ..\demo_models\SmolLM2-135M `
  --stage3 --stage4
```

### 3. Local Web Dashboard (FastAPI + React)

```powershell
# Install Python package with UI dependencies
uv pip install -e ".[dev,full,ui]"

# Build the React frontend
cd ui
npm install
npm run build
cd ..

# Start loopback-only dashboard at http://127.0.0.1:8765
weightdock serve
```

### 4. Python CLI

```powershell
# Stage 1 + 2 + 3 + 4 with JSON and SARIF outputs
weightdock scan demo_models\SmolLM2-135M-Instruct `
  --base demo_models\SmolLM2-135M `
  --policy policy.default.yaml `
  --run-stage3 --run-stage4 `
  --json-out out\report.json `
  --sarif-out out\report.sarif

# Generate Ed25519 keys, sign, and verify an attestation
weightdock keygen --priv out\audit.key --pub out\audit.pub
weightdock scan demo_models\SmolLM2-135M --sign-key out\audit.key --attest-out out\attestation.json
weightdock verify out\attestation.json --pub out\audit.pub
```

*(The legacy `model-audit` CLI alias continues to work alongside `weightdock`.)*

---

## Repository Structure

```text
weightdock/
├── assets/                    # Weightdock SVG/PNG brand marks
├── src/model_audit/           # Python engine, Stage 3/4 runner, FastAPI server, CLI
├── tests/                     # Python unit & API test suite (21 tests)
├── ui/                        # React + Vite + Tailwind web dashboard
├── rust/
│   ├── crates/model-audit-core/   # Native Rust Stage 1/2, policy, SARIF, Ed25519, bridge
│   ├── crates/model-audit-cli/    # Interactive & scriptable Rust CLI
│   └── apps/desktop/              # Tauri v2 desktop app (Rust backend + React UI)
├── deploy/                    # Air-gapped GitHub Action & Dockerfile
└── policy.default.yaml        # Default declarative policy thresholds
```

---

## Running Tests

```powershell
# Python test suite (21 tests)
.\.venv\Scripts\pytest.exe -v

# Rust workspace tests (21 tests)
cd rust
cargo test --workspace
```

---

## License

Released under the [MIT License](LICENSE).
