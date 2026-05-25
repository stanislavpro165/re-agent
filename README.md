<div align="center">
  <h1>🔬 RE-Agent Framework</h1>
  <p><strong>Multi-Agent AI Orchestration for Reverse Engineering</strong></p>
  <p>
    <a href="https://github.com/stanislavpro165/re-agent-framework/blob/main/LICENSE">
      <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
    </a>
    <a href="https://python.org">
      <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
    </a>
    <a href="https://www.capstone-engine.org/">
      <img src="https://img.shields.io/badge/disassembler-Capstone-brightgreen" alt="Capstone">
    </a>
    <img src="https://img.shields.io/badge/agents-5-orange" alt="5 Agents">
    <img src="https://img.shields.io/badge/tokens_per_binary-%7E100K-purple" alt="~100K tokens/bin">
  </p>
</div>

---

**RE-Agent Framework** is an open-source platform that orchestrates specialized AI agents to automate reverse engineering workflows. It chains multiple LLM agents — each focused on a specific analysis domain — with low-level binary analysis tools to produce comprehensive security assessments at scale.

Built for security researchers, red team operators, and reverse engineers who want to leverage AI agents for binary triage, pattern recognition, and vulnerability discovery.

---

## 🏗️ Architecture

```
Binary (.exe/.elf/.bin)         ──→   Comprehensive Report
         │                                ├─ Risk Score
         ▼                                ├─ C2 Indicators
┌─────────────────┐                       ├─ YARA Rules
│  Orchestrator    │                       ├─ Recommendations
│  Agent           │                       └─ Token Usage
└──────┬──────────┘
       │
    ┌──┴──┬─────┬──────┬──────┐
    ▼     ▼     ▼      ▼      ▼
┌─────┐ ┌────┐ ┌────┐ ┌────┐ ┌─────┐
│ Ana-│ │Pat-│ │ C2 │ │ Re-│ │Tools│
│lysis│ │tern│ │Agent│ │port│ │Layer│
└─────┘ └────┘ └────┘ └────┘ └─────┘
```

### The 5 Agents

| Agent | Model | Role |
|---|---|---|
| **Orchestrator** | Claude Sonnet 4.5 | Pipeline planner, coordinator, result synthesizer |
| **Analysis** | Claude Sonnet 4.5 | PE/ELF structure, sections, imports, compiler detection |
| **Pattern** | Claude Haiku 4.5 | Packer, anti-debug, anti-VM, obfuscation detection |
| **C2** | Claude Sonnet 4.5 | URL/IP/domain extraction, embedded configs, DGA candidates |
| **Report** | Claude Haiku 4.5 | Risk scoring, YARA generation, recommendations |

### Core Tools

| Tool | Dependency | Purpose |
|---|---|---|
| `Disassembler` | Capstone | x86/x64/ARM instruction analysis |
| `PEAnalyzer` | pefile + struct | PE header parsing and security characteristics |
| `StringsAnalyzer` | regex | Smart string extraction and classification |
| `YaraGenerator` | — | Automated YARA rule generation |
| `CryptoAnalyzer` | — | Crypto constant and library detection |

---

## ✨ Features

### AI-Driven Analysis
- **Multi-agent chain** — 5 specialized agents collaborate on each binary
- **Sequential pipeline** — structural → pattern → C2 → report with feedback loops
- **Token tracking** — full transparency on per-agent and total consumption
- **Batch processing** — analyze 50+ binaries in a single run
- **Iterative refinement** — low-confidence sections trigger re-analysis

### Detection Capabilities
- **Packer identification** — UPX, Themida, VMProtect, Enigma, ASPack, and 15+ more
- **Anti-debugging enumeration** — 10+ known anti-debug API patterns
- **Anti-VM detection** — hypervisor, VMWare, VirtualBox, QEMU indicators
- **C2 extraction** — embedded URLs, IPs, domains, encryption keys
- **DGA fingerprinting** — domain generation algorithm candidate detection
- **Cryptographic constant identification** — AES, DES, MD5, SHA tables
- **YARA rule generation** — automatic rule creation from findings

### Output
- **Risk score** — 0-10 severity scale with per-factor breakdown
- **Structured JSON report** — machine-readable for downstream automation
- **YARA rules** — ready-to-use detection signatures
- **Actionable recommendations** — prioritized next steps
- **Token consumption report** — per-agent and total cost analysis

---

## 🚀 Installation

```bash
# Clone the repository
git clone https://github.com/stanislavpro165/re-agent-framework.git
cd re-agent-framework

# Install dependencies
pip install -r requirements.txt

# Optional: install additional analysis tools
pip install capstone pefile yara-python unicorn
```

### Quick Start

```bash
# Analyze a single binary
python -m agents.orchestrator --sample ./samples/target.exe

# Batch analyze a directory of binaries
python -m agents.orchestrator --batch ./samples/
```

### Configuration

Edit `config.yaml` to customize:
- Per-agent model selection and parameters
- Tool thresholds (entropy, string length limits)
- Token tracking verbosity
- Output format preferences

---

## 📊 Token Consumption

| Analysis Mode | Prompt | Completion | Total | Use Case |
|---|---|---|---|---|
| Quick scan | ~40K | ~8K | ~48K | Initial triage |
| Standard analysis | ~80K | ~17K | ~97K | Full report |
| Deep analysis | ~200K | ~50K | ~250K | Complex samples |
| Iterative refinement | ~500K | ~100K | ~600K | Obfuscated binaries |
| Batch (50 binaries) | ~4M | ~850K | ~4.85M | Bulk triage |
| Monthly volume | ~16M | ~3.4M | ~19.4M | Regular use |

---

## 🧪 Example Workflow

```python
from agents.orchestrator import OrchestratorAgent

# Initialize
orchestrator = OrchestratorAgent()

# Analyze a binary
report = orchestrator.analyze("sample.exe", verbose=True)

# Access structured results
print(f"Risk Score: {report['summary']['risk_score']}/10")
print(f"C2 Indicators: {len(report['indicators']['c2'])}")
print(f"YARA Rules: {len(report['yara_rules'])}")
print(f"Tokens Used: {report['token_usage']['total']:,}")
```

See [examples/sample_workflow.py](examples/sample_workflow.py) for a complete runnable example.

---

## 🔧 Integration with AI Coding Agents

RE-Agent Framework is designed to work alongside existing AI coding agents:

```
┌─────────────────┐     ┌──────────────────┐     ┌──────────────┐
│ Claude Code /   │ ──→ │  RE-Agent        │ ──→ │ Output JSON  │
│ OpenCode /      │     │  Framework        │     │ + YARA + MD  │
│ Cursor          │     │                   │     │              │
└─────────────────┘     └──────────────────┘     └──────────────┘
```

- **MCP integration** — expose analysis agents as MCP tools
- **CI/CD pipeline** — batch analysis in GitHub Actions
- **IDE integration** — analyze binaries from your editor

---

## 📁 Project Structure

```
re-agent-framework/
├── agents/
│   ├── orchestrator.py      # Main coordinator agent
│   ├── analysis_agent.py    # Binary structure analysis
│   ├── pattern_agent.py     # Malice pattern detection
│   ├── c2_agent.py          # C2 indicator extraction
│   └── report_agent.py      # Report synthesis & YARA
├── tools/
│   ├── disassembler.py      # Capstone wrapper
│   ├── pe_analyzer.py       # PE structure parser
│   ├── strings_analyzer.py  # Smart string classification
│   ├── yara_generator.py    # YARA rule generation
│   └── crypto_analyzer.py   # Crypto artifact detection
├── examples/
│   ├── sample_workflow.py   # Runnable demo script
│   └── sample_report.md     # Example analysis output
├── docs/
│   └── architecture.md      # Full architecture docs
├── config.yaml              # Framework configuration
├── requirements.txt         # Python dependencies
└── README.md                # This file
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Contributions welcome! Areas of interest:
- Additional agent types (behavioral, ML-based detection)
- New tool integrations (Ghidra headless, angr, radare2)
- Additional binary formats (Mach-O, firmware)
- MCP server implementation
- Performance optimization for batch processing

---

<div align="center">
  <p><strong>Built for security researchers, by security researchers.</strong></p>
  <p>Multi-agent AI analysis | 5 specialized agents | ~100K tokens/binary</p>
</div>
