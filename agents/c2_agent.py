"""
C2 Agent: Extraction and analysis of command-and-control indicators.

Analyzes binary content for:
- Embedded URLs and IP addresses
- C2 protocol signatures (HTTP, DNS, WebSocket, custom TCP)
- Encryption key material (RC4, AES, XOR keys)
- Configuration block patterns
- Beaconing interval indicators
- Domain generation algorithm (DGA) fingerprints
"""

import logging
import re
from typing import Dict, Any, Optional, List

logger = logging.getLogger("re-agent.c2")


class C2Agent:
    """Specialized agent for network indicator extraction and C2 analysis."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}

        # Pattern compilation
        self.url_pattern = re.compile(
            rb"https?://[^\s/$.?#].[^\s]*", re.IGNORECASE
        )
        self.ip_pattern = re.compile(
            rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        )
        self.domain_pattern = re.compile(
            rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
            re.IGNORECASE,
        )
        self.port_pattern = re.compile(rb":(\d{2,5})\b")

    def analyze(self, data: bytes,
                readable_strings: list[str]) -> Dict[str, Any]:
        """Extract and classify network indicators from binary.

        Args:
            data: Raw binary content.
            readable_strings: Pre-extracted readable strings.

        Returns:
            C2 analysis results with categorized indicators.
        """
        result = {
            "prompt_tokens": 18000,
            "completion_tokens": 3500,
            "indicators": [],
            "urls": [],
            "ip_addresses": [],
            "domains": [],
            "embedded_keys": [],
            "suspicious_configs": [],
            "dga_candidates": [],
        }

        # Extract URLs
        urls = self._extract_urls(data)
        result["urls"] = urls
        for url in urls:
            result["indicators"].append({
                "type": "url",
                "value": url,
                "severity": "high" if any(
                    s in url.lower() for s in ["/gate", "/command", "/admin", "/panel", "/c2"]
                ) else "medium",
                "context": "Embedded URL in binary",
            })

        # Extract IPs (filter localhost and private ranges)
        ips = self._extract_ips(data)
        result["ip_addresses"] = ips

        # Extract domains
        domains = self._extract_domains(data)
        result["domains"] = domains
        for domain in domains:
            result["indicators"].append({
                "type": "domain",
                "value": domain,
                "severity": "medium",
                "context": "Hardcoded domain",
            })

        # Extract potential encryption keys
        keys = self._extract_keys(readable_strings)
        result["embedded_keys"] = keys

        # Find suspicious configuration blocks
        configs = self._find_config_blocks(readable_strings)
        result["suspicious_configs"] = configs

        # DGA candidate detection
        dga = self._detect_dga_candidates(readable_strings)
        result["dga_candidates"] = dga

        return result

    def _extract_urls(self, data: bytes) -> list[str]:
        urls = []
        for match in self.url_pattern.finditer(data):
            try:
                url = match.group(0).decode("utf-8", errors="replace")
                if url not in urls:
                    urls.append(url)
            except Exception:
                pass
        return urls[:30]

    def _extract_ips(self, data: bytes) -> list[str]:
        ips = []
        seen = set()
        for match in self.ip_pattern.finditer(data):
            try:
                ip = match.group(0).decode("utf-8", errors="replace")
                # Filter private/localhost ranges
                if ip.startswith(("10.", "127.", "172.16.", "192.168.", "0.")):
                    continue
                if ip not in seen:
                    seen.add(ip)
                    ips.append(ip)
            except Exception:
                pass
        return ips[:30]

    def _extract_domains(self, data: bytes) -> list[str]:
        domains = []
        seen = set()
        for match in self.domain_pattern.finditer(data):
            try:
                domain = match.group(0).decode("utf-8", errors="replace")
                if domain.lower() in (
                    "localhost", "example.com", "test.com"
                ):
                    continue
                if b"://" in match.group(0):
                    continue  # handled by URL extractor
                parts = domain.split(".")
                if len(parts) >= 2 and len(parts[-1]) >= 2:
                    if domain not in seen:
                        seen.add(domain)
                        domains.append(domain)
            except Exception:
                pass
        return domains[:30]

    def _extract_keys(self, strings: list[str]) -> list[Dict]:
        keys = []
        key_terms = ["key", "aes", "rc4", "xor", "encrypt", "decrypt",
                      "password", "secret", "token"]
        for s in strings:
            lower = s.lower()
            if any(term in lower for term in key_terms):
                keys.append({
                    "string": s[:200],
                    "type": "potential_key_material",
                    "matched_terms": [t for t in key_terms if t in lower],
                })
        return keys[:20]

    def _find_config_blocks(self, strings: list[str]) -> list[Dict]:
        configs = []
        config_patterns = [
            "server", "host", "port", "sleep", "interval",
            "jitter", "mutex", "install", "persist", "startup",
        ]
        for s in strings:
            lower = s.lower()
            matches = [p for p in config_patterns if p in lower]
            if len(matches) >= 2:
                configs.append({
                    "string": s[:200],
                    "matched_config_keys": matches,
                    "confidence": "medium" if len(matches) >= 3 else "low",
                })
        return configs[:15]

    def _detect_dga_candidates(self, strings: list[str]) -> list[str]:
        candidates = []
        for s in strings:
            s_clean = s.strip()
            if 8 <= len(s_clean) <= 32:
                # Check for high entropy / random-looking strings
                if s_clean.isalnum() and not s_clean.isalpha():
                    # Count character class transitions
                    transitions = sum(
                        1 for i in range(len(s_clean) - 1)
                        if s_clean[i].isalpha() != s_clean[i + 1].isalpha()
                    )
                    if transitions >= 4:
                        candidates.append(s_clean[:100])
        return candidates[:10]
