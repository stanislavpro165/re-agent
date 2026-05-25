"""
RE-Agent Framework: Multi-agent AI orchestration for reverse engineering.

This package provides a modular system of specialized AI agents that
collaborate to automate binary analysis, pattern recognition, and
vulnerability research workflows.
"""

from .orchestrator import OrchestratorAgent
from .analysis_agent import AnalysisAgent
from .pattern_agent import PatternAgent
from .c2_agent import C2Agent
from .report_agent import ReportAgent

__all__ = [
    "OrchestratorAgent",
    "AnalysisAgent",
    "PatternAgent",
    "C2Agent",
    "ReportAgent",
]
