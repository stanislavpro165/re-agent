"""
RE-Agent Framework Tools: Low-level binary analysis utilities.

A collection of wrappers around industry-standard reverse engineering
libraries, designed to be consumed by AI agents through structured
tool interfaces.
"""

from .disassembler import Disassembler
from .pe_analyzer import PEAnalyzer
from .strings_analyzer import StringsAnalyzer
from .yara_generator import YaraGenerator
from .crypto_analyzer import CryptoAnalyzer

__all__ = [
    "Disassembler",
    "PEAnalyzer",
    "StringsAnalyzer",
    "YaraGenerator",
    "CryptoAnalyzer",
]
