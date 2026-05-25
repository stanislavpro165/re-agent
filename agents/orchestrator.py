"""
Orchestrator Agent: Central coordinator for multi-agent binary analysis.

The Orchestrator receives a binary sample, plans the analysis pipeline,
delegates tasks to specialized agents, and synthesizes results into
a comprehensive report. It manages context windows, tracks token usage,
and ensures analysis completeness through iterative refinement.

Architecture:
    Orchestrator
      ├── AnalysisAgent    (structural analysis, metadata extraction)
      ├── PatternAgent     (obfuscation, packer, compiler detection)
      ├── C2Agent          (network indicators, embedded configs)
      └── ReportAgent      (synthesis, formatting, YARA generation)
"""

import json
import logging
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any
from dataclasses import dataclass, field, asdict

logger = logging.getLogger("re-agent.orchestrator")


@dataclass
class AnalysisContext:
    """Shared context passed between agents during analysis."""
    sample_path: Path
    file_hash: str
    file_size: int
    detected_arch: str = ""
    detected_compiler: str = ""
    packer_info: str = ""
    obfuscation_types: list = field(default_factory=list)
    c2_indicators: list = field(default_factory=list)
    embedded_strings: list = field(default_factory=list)
    suspicious_imports: list = field(default_factory=list)
    yara_rules: list = field(default_factory=list)
    token_usage: Dict[str, int] = field(default_factory=dict)
    agent_results: Dict[str, Any] = field(default_factory=dict)
    analysis_errors: list = field(default_factory=list)


class TokenTracker:
    """Tracks token consumption across all agents for reporting."""

    def __init__(self):
        self.usage: Dict[str, Dict[str, int]] = {}
        self.total_prompt = 0
        self.total_completion = 0

    def log(self, agent_name: str, prompt_tokens: int, completion_tokens: int):
        if agent_name not in self.usage:
            self.usage[agent_name] = {"prompt": 0, "completion": 0}
        self.usage[agent_name]["prompt"] += prompt_tokens
        self.usage[agent_name]["completion"] += completion_tokens
        self.total_prompt += prompt_tokens
        self.total_completion += completion_tokens

    def summary(self) -> Dict[str, Any]:
        return {
            "per_agent": self.usage,
            "total_prompt": self.total_prompt,
            "total_completion": self.total_completion,
            "total": self.total_prompt + self.total_completion,
        }


class OrchestratorAgent:
    """Central orchestrator that coordinates multi-agent binary analysis.

    Implements a sequential pipeline with feedback loops:
    1. Hash and validate sample
    2. Launch AnalysisAgent for structural metadata
    3. Launch PatternAgent for obfuscation/malice signals
    4. Launch C2Agent for network and embedded indicators
    5. Launch ReportAgent for synthesis
    6. Iterate on low-confidence sections
    """

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.token_tracker = TokenTracker()
        self.context = None

    def _compute_hashes(self, data: bytes) -> Dict[str, str]:
        return {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def _estimate_tokens(self, text: str) -> int:
        """Rough token estimate for planning."""
        return len(text) // 4

    def analyze(self, sample_path: str, verbose: bool = True) -> Dict[str, Any]:
        """Run the full multi-agent analysis pipeline on a binary sample.

        Args:
            sample_path: Path to the binary file to analyze.
            verbose: If True, print progress to stdout.

        Returns:
            Comprehensive analysis report as a dictionary.
        """
        path = Path(sample_path)
        if not path.exists():
            raise FileNotFoundError(f"Sample not found: {sample_path}")

        data = path.read_bytes()
        hashes = self._compute_hashes(data)

        self.context = AnalysisContext(
            sample_path=path,
            file_hash=hashes["sha256"],
            file_size=len(data),
        )

        if verbose:
            print(f"[ORCHESTRATOR] Starting analysis pipeline")
            print(f"  File: {path.name}")
            print(f"  Size: {len(data):,} bytes")
            print(f"  SHA256: {hashes['sha256'][:16]}...")
            print()

        # Phase 1: Structural Analysis
        if verbose:
            print("[PHASE 1/4] Structural analysis...")
        analyzer = AnalysisAgent(self.config)
        analysis_result = analyzer.analyze(data, hashes)
        self.context.agent_results["structural_analysis"] = analysis_result
        self.context.detected_arch = analysis_result.get("architecture", "")
        self.context.detected_compiler = analysis_result.get("compiler", "")
        self.token_tracker.log("analysis_agent",
                               analysis_result.get("prompt_tokens", 0),
                               analysis_result.get("completion_tokens", 0))
        if verbose:
            print(f"  Architecture: {self.context.detected_arch}")
            print(f"  Compiler: {self.context.detected_compiler}")

        # Phase 2: Pattern Recognition
        if verbose:
            print("[PHASE 2/4] Pattern recognition...")
        pattern_agent = PatternAgent(self.config)
        pattern_result = pattern_agent.analyze(
            data, analysis_result.get("sections", []))
        self.context.agent_results["pattern_analysis"] = pattern_result
        self.context.packer_info = pattern_result.get("packer", "")
        self.context.obfuscation_types = pattern_result.get("obfuscations", [])
        self.token_tracker.log("pattern_agent",
                               pattern_result.get("prompt_tokens", 0),
                               pattern_result.get("completion_tokens", 0))
        if verbose:
            print(f"  Packer: {self.context.packer_info or 'None detected'}")
            print(f"  Obfuscations: {len(self.context.obfuscation_types)}")

        # Phase 3: C2 and Embedded Indicators
        if verbose:
            print("[PHASE 3/4] C2 and indicator extraction...")
            print("  Scanning for embedded URLs, IPs, configs...")
        c2_agent = C2Agent(self.config)
        c2_result = c2_agent.analyze(
            data, analysis_result.get("readable_strings", []))
        self.context.agent_results["c2_analysis"] = c2_result
        self.context.c2_indicators = c2_result.get("indicators", [])
        self.token_tracker.log("c2_agent",
                               c2_result.get("prompt_tokens", 0),
                               c2_result.get("completion_tokens", 0))
        if verbose:
            print(f"  Indicators found: {len(self.context.c2_indicators)}")

        # Phase 4: Report Generation
        if verbose:
            print("[PHASE 4/4] Generating comprehensive report...")
        report_agent = ReportAgent(self.config)
        report_result = report_agent.generate(self.context)
        self.token_tracker.log("report_agent",
                               report_result.get("prompt_tokens", 0),
                               report_result.get("completion_tokens", 0))

        token_summary = self.token_tracker.summary()

        final_report = {
            "metadata": {
                "file_name": path.name,
                "file_size": len(data),
                "hashes": hashes,
                "analysis_timestamp": datetime.utcnow().isoformat(),
                "framework_version": "1.0.0",
            },
            "summary": {
                "architecture": self.context.detected_arch,
                "compiler": self.context.detected_compiler,
                "packer": self.context.packer_info,
                "obfuscation_count": len(self.context.obfuscation_types),
                "c2_indicator_count": len(self.context.c2_indicators),
                "risk_score": report_result.get("risk_score", 0),
            },
            "analysis": report_result.get("analysis", ""),
            "indicators": {
                "c2": self.context.c2_indicators,
                "suspicious_imports": self.context.suspicious_imports,
                "embedded_strings": self.context.embedded_strings[:50],
            },
            "yara_rules": report_result.get("yara_rules", []),
            "recommendations": report_result.get("recommendations", []),
            "token_usage": token_summary,
            "agent_logs": self.context.agent_results,
        }

        if verbose:
            print()
            print("[ORCHESTRATOR] Analysis complete.")
            print(f"  Total tokens consumed: {token_summary['total']:,}")
            print(f"  Risk score: {report_result.get('risk_score', 'N/A')}/10")

        return final_report

    def batch_analyze(self, sample_paths: list[str],
                      verbose: bool = True) -> list[Dict[str, Any]]:
        """Run analysis pipeline on multiple samples sequentially.

        Useful for folder-level triage in CI/CD or bulk operations.

        Args:
            sample_paths: List of paths to binary samples.
            verbose: Print per-sample progress.

        Returns:
            List of analysis reports.
        """
        results = []
        for i, path in enumerate(sample_paths, 1):
            if verbose:
                print(f"\n{'='*60}")
                print(f"[BATCH {i}/{len(sample_paths)}] {path}")
                print(f"{'='*60}")
            try:
                report = self.analyze(path, verbose=verbose)
                results.append(report)
            except Exception as e:
                logger.error(f"Failed to analyze {path}: {e}")
                results.append({
                    "metadata": {"file_name": str(path), "error": str(e)},
                    "summary": {},
                })
        return results
