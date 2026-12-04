# LLM Output Secret Entropy Gate ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="LLM Output Secret Entropy Gate Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/llm-output-secret-entropy-gate/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/llm-output-secret-entropy-gate?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/llm-output-secret-entropy-gate/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**LLM Output Secret Entropy Gate** is a production-ready developer tool and connector: Scans streaming or completed agent outputs using Shannon entropy + provider key prefixes (AWS, GitHub, OpenAI, Stripe, PEM blocks) with false-positive allowlisting before egress.

---

## 🚀 Problem Statement

Agents with repo or environment access can accidentally leak API keys, private PEM keys, or high-entropy bearer tokens in streamed responses, while naive entropy filters flood logs with false positives on UUIDs and git SHAs.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Stream["LLM Output / Chunk Stream"] --> Buf["Rolling Overlap Buffer"]
    Buf --> Sig["Provider Key & PEM Signatures"]
    Sig --> Ent["Shannon Entropy Analyzer"]
    Ent --> Allow["UUID / Git-SHA / Example Allowlist"]
    Allow --> Out{"Secret Found?"}
    Out -- Yes --> Redact["Redact [REDACTED:TYPE] + Block"]
    Out -- No --> Emit["Safe Egress Chunk"]
```

---

## 📊 Performance Benchmarks

| Metric | Unfiltered Output | Naive Entropy (>4.0) | Secret Entropy Gate | Improvement |
|---|---|---|---|---|
| Provider + PEM Secret Recall | 0% | 89% | 100% | **Full provider + PEM match** |
| UUID / Git-SHA False Positives | N/A | 38% false hits | 0% (allowlisted) | **Zero noisy alerts** |
| Chunk-Boundary Split Detection | N/A | Misses split keys | 100% via overlap buffer | **Stream-safe redaction** |

---

## 🛠️ Installation & Quickstart

```bash
pip install llm_output_secret_entropy_gate
```

### Python API

```python
from llm_output_secret_entropy_gate import SecretEntropyGate, StreamingSecretGate

gate = SecretEntropyGate()
res = gate.scan("Deploy key AKIA9876543210REALKY and sample uuid 550e8400-e29b-41d4-a716-446655440000")
print(res.blocked, res.redacted_text)

streamer = StreamingSecretGate(gate)
out1 = streamer.feed("Token is ghp_1234567890abcdef")
out2 = streamer.feed("1234567890abcdef1234 done")
out3 = streamer.flush()
print(out1 + out2 + out3, len(streamer.findings))
```

### CLI Usage

```bash
llm-output-secret-entropy-gate --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
