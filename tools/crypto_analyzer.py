"""
Crypto Analyzer Tool: Detection of cryptographic primitives and constants.

Identifies:
- Known cryptographic constant tables (AES, DES, SHA, etc.)
- S-box and permutation tables
- Cryptographic library signatures (OpenSSL, Crypto++, etc.)
- Random number generator patterns
- Entropy-based encryption detection
"""

import logging
from typing import Dict, Any, Optional, List
from math import log2

logger = logging.getLogger("re-agent.tools.crypto")


class CryptoAnalyzer:
    """Cryptographic artifact detection in binary data."""

    # Known crypto constant tables
    AES_SBOX = bytes([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    ])

    DES_IP_TABLE = bytes([
        0x3a, 0x32, 0x2a, 0x22, 0x1a, 0x12, 0x0a, 0x02,
        0x3c, 0x34, 0x2c, 0x24, 0x1c, 0x14, 0x0c, 0x04,
    ])

    MD5_INIT = bytes([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ])

    SHA256_INIT = bytes([
        0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85,
        0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
    ])

    KNOWN_CONSTANTS = {
        "AES S-Box (partial)": AES_SBOX,
        "DES IP Table": DES_IP_TABLE,
        "MD5 Initial Hash": MD5_INIT,
        "SHA-256 Initial Hash": SHA256_INIT,
    }

    # Crypto library signatures
    LIBRARY_SIGNATURES = {
        "OpenSSL": [b"OpenSSL", b"openssl", b"libeay", b"ssleay"],
        "Crypto++": [b"cryptopp", b"CryptoPP", b"Crypto++"],
        "LibTomCrypt": [b"libtomcrypt", b"LibTomCrypt"],
        "mbedTLS": [b"mbedtls", b"MBEDTLS"],
        "WolfSSL": [b"wolfssl", b"WolfSSL", b"cyassl"],
        "Botan": [b"Botan", b"botan"],
        "NSS": [b"libnss", b"NSS_"],
        "BCrypt": [b"BCrypt", b"bcrypt"],
        "CNG": [b"CNG", b"cng"],
    }

    def analyze(self, data: bytes, strings: list[str]) -> Dict[str, Any]:
        """Detect cryptographic artifacts in binary.

        Args:
            data: Raw binary content.
            strings: Pre-extracted readable strings.

        Returns:
            Crypto analysis results.
        """
        result = {
            "crypto_constants": [],
            "crypto_libraries": [],
            "high_entropy_regions": [],
            "potential_keys": [],
            "encryption_detected": False,
        }

        # Find known crypto constant tables
        for name, sig in self.KNOWN_CONSTANTS.items():
            if sig in data:
                result["crypto_constants"].append({
                    "name": name,
                    "offset": hex(data.find(sig)),
                    "confidence": "high",
                })
                result["encryption_detected"] = True

        # Find crypto library strings
        for lib, signatures in self.LIBRARY_SIGNATURES.items():
            for sig in signatures:
                if sig in data:
                    result["crypto_libraries"].append({
                        "library": lib,
                        "matched": sig.decode(errors="replace"),
                    })
                    result["encryption_detected"] = True
                    break

        # Find potential XOR keys
        keys = self._find_potential_keys(strings)
        result["potential_keys"] = keys[:10]

        # Detect high-entropy regions
        regions = self._find_high_entropy_regions(data)
        result["high_entropy_regions"] = regions[:20]

        return result

    def _find_potential_keys(self, strings: list[str]) -> List[Dict]:
        keys = []
        key_indicators = [
            "0x", "key", "KEY", "iv", "IV", "salt", "SALT",
            "nonce", "NONCE", "secret", "SECRET",
        ]
        for s in strings:
            if len(s) < 4:
                continue
            # Check for hex strings
            if all(c in "0123456789abcdefABCDEF" for c in s) and len(s) >= 16:
                keys.append({
                    "type": "hex_key_candidate",
                    "value": s[:100],
                    "length": len(s),
                })
            # Check for indicator keywords
            elif any(ind in s for ind in key_indicators):
                keys.append({
                    "type": "key_reference",
                    "value": s[:200],
                })
        return keys

    def _find_high_entropy_regions(self, data: bytes,
                                    chunk_size: int = 256) -> List[Dict]:
        regions = []
        for i in range(0, len(data) - chunk_size, chunk_size // 2):
            chunk = data[i:i + chunk_size]
            if len(chunk) < 64:
                continue
            entropy = 0.0
            for x in range(256):
                p = chunk.count(x) / len(chunk)
                if p > 0:
                    entropy -= p * log2(p)
            if entropy > 7.5:
                regions.append({
                    "offset": hex(i),
                    "size": len(chunk),
                    "entropy": round(entropy, 2),
                })
        return regions
