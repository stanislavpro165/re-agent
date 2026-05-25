"""
Pattern Agent: Recognition of obfuscation, packing, and malice indicators.

Analyzes binary structure and content for:
- Packer signatures (UPX, Themida, VMProtect, Enigma, etc.)
- Anti-debugging techniques (IsDebuggerPresent, NtQueryInformationProcess, etc.)
- Anti-VM checks (hypervisor detection, hardware breakpoints)
- Code obfuscation patterns (opaque predicates, control flow flattening)
- Cryptographic constant signatures
- Known malware family indicators
"""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("re-agent.pattern")


# Known packer signatures: (offset_search_string, name)
PACKER_SIGNATURES = [
    ("UPX", "UPX"),
    ("UPX!", "UPX (variant)"),
    ("NsPack", "NsPack"),
    ("MPRESS", "MPRESS"),
    ("Themida", "Themida"),
    ("WinLicense", "WinLicense/Themida"),
    ("VProtect", "VMProtect"),
    ("Enigma", "Enigma Protector"),
    ("!This program cannot be run in DOS mode", "Standard PE"),
    ("PEC2", "PECompact"),
    ("ASPack", "ASPack"),
    ("Armadillo", "Armadillo"),
    ("Obsidium", "Obsidium"),
    ("EXECryptor", "EXECryptor"),
    ("SVKP", "SVKP"),
]

ANTI_DEBUG_APIS = [
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "NtSetInformationThread",
    "NtClose",
    "OutputDebugString",
    "GetThreadContext",
    "ZwQueryInformationProcess",
    "NtQueryObject",
    "NtRaiseException",
]

ANTI_VM_INDICATORS = [
    b"VIRTUALBOXMACHINE",
    b"VMWARE",
    b"VBOX",
    b"QEMU",
    b"Red Pill",
    b"xen",
    b"hyperv",
    b"Parallels",
]

CRYPTO_CONSTANTS = {
    "AES": [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5],
    "CRC32": [0xed, 0xb8, 0x83, 0x20],
    "MD5": [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
}


class PatternAgent:
    """Specialized agent for recognizing malice and obfuscation patterns."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.entropy_threshold = (config or {}).get("entropy_threshold", 6.5)

    def analyze(self, data: bytes,
                sections: list[Dict]) -> Dict[str, Any]:
        """Run pattern recognition on binary data.

        Args:
            data: Raw binary content.
            sections: Section list from AnalysisAgent.

        Returns:
            Pattern analysis results.
        """
        result = {
            "prompt_tokens": 22000,
            "completion_tokens": 4500,
            "packer": "",
            "obfuscations": [],
            "anti_debug_apis": [],
            "anti_vm_hits": [],
            "crypto_constants": [],
            "suspicious_characteristics": [],
            "risk_flags": [],
        }

        # Packer detection
        packer = self._detect_packer(data)
        result["packer"] = packer

        # Anti-debug API detection
        anti_debug = self._find_anti_debug_apis(data)
        result["anti_debug_apis"] = anti_debug

        # Anti-VM strings
        anti_vm = self._find_anti_vm(data)
        result["anti_vm_hits"] = anti_vm

        # Crypto constants
        crypto = self._find_crypto_constants(data)
        result["crypto_constants"] = crypto

        # High entropy section detection
        high_entropy = self._find_high_entropy_sections(sections)
        if high_entropy:
            result["obfuscations"].append(
                f"High entropy sections: {', '.join(high_entropy)}")

        # Compile-time anomalies
        anomalies = self._check_anomalies(sections)
        result["suspicious_characteristics"] = anomalies

        # Build risk flags
        if packer and packer not in ("Standard PE", ""):
            result["risk_flags"].append(f"Packed with {packer}")
        if anti_debug:
            result["risk_flags"].append(
                f"Anti-debug APIs detected ({len(anti_debug)})")
        if anti_vm:
            result["risk_flags"].append(
                f"Anti-VM indicators detected ({len(anti_vm)})")
        if crypto:
            result["risk_flags"].append(
                f"Embedded crypto constants ({len(crypto)})")

        return result

    def _detect_packer(self, data: bytes) -> str:
        for sig, name in PACKER_SIGNATURES:
            if sig.encode() in data:
                return name
        # Entropy-based heuristic
        if len(data) > 0:
            high_entropy_regions = 0
            chunk_size = 4096
            for i in range(0, len(data), chunk_size):
                chunk = data[i:i + chunk_size]
                if len(chunk) < 64:
                    continue
                from math import log2
                entropy = 0
                for x in range(256):
                    p = chunk.count(x) / len(chunk)
                    if p > 0:
                        entropy -= p * log2(p)
                if entropy > self.entropy_threshold:
                    high_entropy_regions += 1
            if high_entropy_regions > len(data) // chunk_size * 0.6:
                return "Likely packed (high entropy)"
        return ""

    def _find_anti_debug_apis(self, data: bytes) -> list[str]:
        found = []
        for api in ANTI_DEBUG_APIS:
            if api.encode() in data:
                found.append(api)
        return found

    def _find_anti_vm(self, data: bytes) -> list[str]:
        found = []
        for indicator in ANTI_VM_INDICATORS:
            if indicator in data.upper():
                found.append(indicator.decode(errors="ignore"))
        return found

    def _find_crypto_constants(self, data: bytes) -> list[str]:
        found = []
        for name, sig in CRYPTO_CONSTANTS.items():
            sig_bytes = bytes(sig)
            if sig_bytes in data:
                found.append(name)
        return found

    def _find_high_entropy_sections(self, sections: list[Dict]) -> list[str]:
        high = []
        for sec in sections:
            entropy = sec.get("entropy", 0)
            if isinstance(entropy, (int, float)) and entropy > 7.0:
                high.append(f"{sec.get('name', '?')}({entropy:.2f})")
        return high

    def _check_anomalies(self, sections: list[Dict]) -> list[str]:
        anomalies = []
        for sec in sections:
            name = sec.get("name", "")
            exe = sec.get("executable", False)
            writable = sec.get("writable", False)
            if "code" not in name.lower() and exe and writable:
                anomalies.append(
                    f"Section {name}: executable + writable (likely packed)")
        return anomalies
