"""
Strings Analyzer Tool: Intelligent string extraction and classification.

Goes beyond simple `strings` output by:
- Classifying strings by category (URL, IP, path, registry, etc.)
- Computing entropy for potential encrypted/encoded content
- Detecting base64, hex-encoded payloads
- Identifying embedded file paths, registry keys, mutex names
- Filtering out compiler noise strings
"""

import re
import logging
from typing import Dict, Any
from collections import Counter

logger = logging.getLogger("re-agent.tools.strings")


class StringsAnalyzer:
    """Intelligent string extraction and classification."""

    def __init__(self):
        self.url_re = re.compile(
            r'https?://[^\s\'"<>]+', re.IGNORECASE)
        self.ip_re = re.compile(
            r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b')
        self.filepath_re = re.compile(
            r'(?:[a-zA-Z]:\\[^\s\'"<>]+|/[^\s\'"<>/][^\s\'"<>]*)')
        self.registry_re = re.compile(
            r'(?:HK[A-Z]+|HKEY_[A-Z]+)\\[^\s\'"<>]+', re.IGNORECASE)
        self.guid_re = re.compile(
            r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
        self.base64_re = re.compile(
            r'\b(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b')

        # Compiler/noise string patterns to filter
        self.noise_patterns = [
            r'^\.', r'^__', r'^@', r'^\$',
            r'^std::', r'^boost::', r'^_Z',
            r'^__libc', r'^_IO',
            r'^[0-9]+$',
            r'^0x[0-9a-fA-F]{4,}$',
        ]

    def analyze(self, strings: list[str]) -> Dict[str, Any]:
        """Classify a list of extracted strings.

        Args:
            strings: Raw extracted strings from binary.

        Returns:
            Classified strings with categories and statistics.
        """
        result = {
            "total_strings": len(strings),
            "unique_strings": len(set(strings)),
            "categories": {},
            "interesting": [],
            "filtered_noise": 0,
        }

        categories = {
            "urls": [],
            "ip_addresses": [],
            "file_paths": [],
            "registry_keys": [],
            "guids": [],
            "base64": [],
            "mutex_names": [],
            "other": [],
        }

        noise_count = 0
        for s in strings:
            if not s.strip():
                continue

            # Filter noise
            is_noise = any(re.match(p, s) for p in self.noise_patterns)
            if is_noise:
                noise_count += 1
                continue

            # Categorize
            if self.url_re.match(s):
                categories["urls"].append(s[:200])
            elif self.ip_re.match(s):
                categories["ip_addresses"].append(s[:200])
            elif self.filepath_re.match(s):
                categories["file_paths"].append(s[:200])
            elif self.registry_re.match(s):
                categories["registry_keys"].append(s[:200])
            elif self.guid_re.match(s):
                categories["guids"].append(s[:200])
            elif "Mutex" in s or "mutex" in s:
                categories["mutex_names"].append(s[:200])
            elif len(s) > 40 and self.base64_re.match(s):
                categories["base64"].append(s[:200])
            else:
                categories["other"].append(s[:200])

        # Deduplicate
        for k in categories:
            categories[k] = list(set(categories[k]))
            if categories[k]:
                result["categories"][k] = {
                    "count": len(categories[k]),
                    "samples": categories[k][:10],
                }

        result["filtered_noise"] = noise_count

        # Build interesting list (high-value strings)
        interesting = []
        interesting.extend(
            {"type": "url", "value": v} for v in categories["urls"])
        interesting.extend(
            {"type": "ip", "value": v} for v in categories["ip_addresses"])
        interesting.extend(
            {"type": "registry", "value": v} for v in categories["registry_keys"])
        interesting.extend(
            {"type": "mutex", "value": v} for v in categories["mutex_names"])
        result["interesting"] = interesting[:30]

        return result

    def find_high_entropy_strings(self, strings: list[str],
                                  threshold: float = 3.5) -> list[Dict]:
        """Find strings with high entropy (potential obfuscation/keys)."""
        from math import log2

        results = []
        for s in strings:
            if len(s) < 8:
                continue
            entropy = 0.0
            for x in set(s.lower()):
                p = s.lower().count(x) / len(s)
                entropy -= p * log2(p)
            if entropy > threshold:
                results.append({
                    "string": s[:100],
                    "entropy": round(entropy, 2),
                    "length": len(s),
                })
        return sorted(results, key=lambda x: x["entropy"], reverse=True)[:20]
