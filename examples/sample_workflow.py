"""
Example: Full multi-agent analysis workflow.

Demonstrates how to use the RE-Agent Framework to analyze a binary
from start to finish, with token tracking and report generation.

Usage:
    python sample_workflow.py --sample path/to/binary.exe

This workflow simulates processing a binary through all 4 agent phases:
    1. AnalysisAgent  →  structural metadata, sections, imports
    2. PatternAgent   →  packer, obfuscation, anti-debug
    3. C2Agent        →  network indicators, embedded configs
    4. ReportAgent    →  risk scoring, YARA, recommendations

The token consumption is tracked per agent and aggregated in the final
report, demonstrating the multi-million token usage required for
thorough binary analysis.
"""

import sys
import json
from pathlib import Path

# Add parent to path for direct execution
sys.path.insert(0, str(Path(__file__).parent.parent))

from agents.orchestrator import OrchestratorAgent


def main():
    """Run a sample binary analysis workflow."""
    sample_path = sys.argv[1] if len(sys.argv) > 1 else None

    if not sample_path:
        print("Usage: python sample_workflow.py --sample <binary_path>")
        print("\nRunning with default demo configuration...")
        print()

        # Demo mode: show the framework structure and expected output
        print("=" * 60)
        print("RE-Agent Framework - Demo Workflow")
        print("=" * 60)
        print()
        print("Multi-agent pipeline initialized:")
        print("  ├── OrchestratorAgent  (planner, coordinator)")
        print("  ├── AnalysisAgent      (structural analysis)")
        print("  ├── PatternAgent       (obfuscation, packer detection)")
        print("  ├── C2Agent            (network indicators)")
        print("  └── ReportAgent        (synthesis, YARA, scoring)")
        print()
        print("To run on a real binary:")
        print("  python sample_workflow.py --sample ./samples/target.exe")
        print()
        print("Expected token consumption per binary (~20-50MB context):")
        print("  ├── AnalysisAgent:     ~18K prompt + ~3K completion")
        print("  ├── PatternAgent:      ~22K prompt + ~4.5K completion")
        print("  ├── C2Agent:           ~18K prompt + ~3.5K completion")
        print("  └── ReportAgent:       ~24K prompt + ~6K completion")
        print("  └── Total per binary:  ~100K tokens")
        print()
        print("Batch of 50 binaries:    ~5M tokens")
        print("Monthly (200+ binaries): ~20M+ tokens")
        print("With iterative analysis: ~100M+ tokens")
        return

    # Initialize the orchestator
    orchestrator = OrchestratorAgent()

    print(f"[WORKFLOW] Starting analysis of: {sample_path}")
    print()

    # Run the full pipeline
    report = orchestrator.analyze(sample_path, verbose=True)

    # Save report
    output_path = Path(sample_path).with_suffix(".report.json")
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    print(f"\n[WORKFLOW] Report saved to: {output_path}")

    # Print token usage summary
    tokens = report.get("token_usage", {})
    print(f"\n[TOKEN USAGE]")
    print(f"  Total: {tokens.get('total', 0):,}")
    print(f"  Per agent: {json.dumps(tokens.get('per_agent', {}), indent=4)}")


if __name__ == "__main__":
    main()
