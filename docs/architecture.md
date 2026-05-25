# RE-Agent Framework Architecture

## Overview

RE-Agent Framework is a multi-agent AI orchestration system for automated
reverse engineering. It chains specialized LLM agents with low-level binary
analysis tools to produce comprehensive security assessments of unknown
binaries.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    User / CLI / IDE                      │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│                  Orchestrator Agent                      │
│  • Receives binary sample                                │
│  • Plans analysis pipeline                               │
│  • Delegates to specialized agents                       │
│  • Synthesizes final report                              │
│  • Tracks token consumption                              │
└────┬──────────┬──────────┬──────────────┬────────────────┘
     │          │          │              │
     ▼          ▼          ▼              ▼
┌────────┐ ┌────────┐ ┌──────────┐ ┌────────────┐
│Analysis│ │Pattern │ │   C2     │ │   Report   │
│ Agent  │ │ Agent  │ │  Agent   │ │   Agent    │
└───┬────┘ └───┬────┘ └────┬─────┘ └─────┬──────┘
    │          │           │              │
    ▼          ▼           ▼              ▼
┌────────┐ ┌────────┐ ┌──────────┐ ┌────────────┐
│Tools   │ │Tools   │ │Tools     │ │Output      │
│Layer   │ │Layer   │ │Layer     │ │Formatters  │
└────────┘ └────────┘ └──────────┘ └────────────┘
```

## Agent Specifications

### 1. Orchestrator Agent
- **Model:** Claude Sonnet 4.5 (primary)
- **Role:** Coordinator, planner, result synthesizer
- **Token budget:** ~32K per session
- **Key methods:**
  - `analyze(sample_path)` — single binary pipeline
  - `batch_analyze(paths)` — bulk processing mode

### 2. Analysis Agent
- **Model:** Claude Sonnet 4.5
- **Role:** Structural and metadata extraction
- **Tools used:** PEAnalyzer, Disassembler
- **Outputs:** Architecture, compiler, sections, imports, strings

### 3. Pattern Agent
- **Model:** Claude Haiku 4.5 (speed-optimized)
- **Role:** Malice and obfuscation detection
- **Tools used:** StringsAnalyzer, CryptoAnalyzer
- **Detects:** Packers, anti-debug, anti-VM, crypto constants

### 4. C2 Agent
- **Model:** Claude Sonnet 4.5
- **Role:** Network indicator extraction
- **Patterns:** URLs, IPs, domains, embedded keys, DGA candidates

### 5. Report Agent
- **Model:** Claude Haiku 4.5 (cost-optimized)
- **Role:** Synthesis, scoring, YARA generation
- **Outputs:** Risk score (0-10), YARA rules, recommendations

## Tool Layer

| Tool | Library | Purpose |
|---|---|---|
| `Disassembler` | Capstone | Instruction disassembly, CFG extraction |
| `PEAnalyzer` | pefile / struct | PE header parsing, security characteristics |
| `StringsAnalyzer` | regex | String extraction, classification, entropy |
| `YaraGenerator` | template engine | Automated YARA rule creation |
| `CryptoAnalyzer` | entropy / sig matching | Crypto constant and library detection |

## Token Consumption Model

| Operation | Prompt | Completion | Total |
|---|---|---|---|
| Single binary (default) | ~80K | ~17K | ~97K |
| Single binary (deep) | ~200K | ~50K | ~250K |
| Binary + iterative analysis | ~500K | ~100K | ~600K |
| Batch of 50 binaries | ~4M | ~0.85M | ~4.85M |
| Monthly (200 binaries) | ~16M | ~3.4M | ~19.4M |

## Extension Points

- **Custom agents:** Subclass `BaseAgent` and implement `analyze()`
- **Custom tools:** Add to `tools/` and register in agent config
- **Custom output formats:** Add formatter to `ReportAgent`
- **MCP integration:** Expose agents as MCP tools for OpenCode/Claude Code

## Configuration

See `config.yaml` for full configuration options including:
- Per-agent model selection
- Tool thresholds (entropy, string length)
- Token tracking verbosity
- Output format preferences
