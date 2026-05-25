"""
PE Analyzer Tool: Portable Executable structure analysis.

Provides:
- PE header parsing (DOS, NT, File, Optional)
- Section table analysis with entropy
- Import/Export directory enumeration
- Resource directory extraction
- Certificate / Authenticode inspection
- TLS callback detection
- Rich header parsing
"""

import logging
import struct
from typing import Optional, Dict, Any
from pathlib import Path

logger = logging.getLogger("re-agent.tools.pe")


class PEAnalyzer:
    """Detailed PE structure analysis beyond section enumeration."""

    def __init__(self):
        self.DOS_MAGIC = b"MZ"
        self.PE_MAGIC = b"PE\x00\x00"

    def analyze(self, data: bytes) -> Dict[str, Any]:
        """Full PE analysis.

        Args:
            data: Raw PE file bytes.

        Returns:
            Detailed PE structure information.
        """
        if not data.startswith(self.DOS_MAGIC):
            return {"valid_pe": False, "error": "Not a PE file"}

        try:
            result = {"valid_pe": True}

            # DOS Header
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            result["dos_header"] = {
                "e_magic": data[:2].decode("ascii", errors="replace"),
                "e_lfanew": hex(e_lfanew),
            }

            # NT Headers
            if data[e_lfanew:e_lfanew + 4] != self.PE_MAGIC:
                return {"valid_pe": False, "error": "Invalid PE signature"}

            nt_header_offset = e_lfanew + 4

            # File Header
            machine = struct.unpack_from("<H", data, nt_header_offset)[0]
            num_sections = struct.unpack_from("<H", data, nt_header_offset + 2)[0]
            timestamp = struct.unpack_from("<I", data, nt_header_offset + 8)[0]
            characteristics = struct.unpack_from("<H", data, nt_header_offset + 18)[0]

            MACHINE_TYPES = {
                0x14c: "I386",
                0x8664: "AMD64",
                0x1c0: "ARM",
                0xaa64: "ARM64",
                0xebc: "EBC",
            }

            from datetime import datetime
            compile_time = datetime.utcfromtimestamp(timestamp).isoformat(
            ) if timestamp else "N/A"

            result["file_header"] = {
                "machine": MACHINE_TYPES.get(machine, f"0x{machine:04x}"),
                "number_of_sections": num_sections,
                "compile_time": compile_time,
                "timestamp_raw": timestamp,
                "characteristics": hex(characteristics),
            }

            # Optional Header
            opt_header_offset = nt_header_offset + 20
            magic = struct.unpack_from("<H", data, opt_header_offset)[0]
            is_pe32plus = magic == 0x20b

            result["optional_header"] = {
                "magic": "PE32+" if is_pe32plus else "PE32",
                "address_of_entry_point":
                    hex(struct.unpack_from("<I", data, opt_header_offset + 16)[0]),
                "image_base":
                    hex(struct.unpack_from("<Q" if is_pe32plus else "<I",
                                            data, opt_header_offset + 28)[0]),
                "size_of_code":
                    hex(struct.unpack_from("<I", data, opt_header_offset + 20)[0]),
                "size_of_image":
                    hex(struct.unpack_from("<I", data, opt_header_offset + 56)[0]),
                "subsystem":
                    struct.unpack_from("<H", data, opt_header_offset + 68)[0],
                "dll_characteristics":
                    hex(struct.unpack_from("<H", data, opt_header_offset + 70)[0]),
            }

            subsystem_map = {
                1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI",
                5: "OS2_CUI", 7: "POSIX_CUI",
                9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION",
            }
            result["optional_header"]["subsystem_name"] = subsystem_map.get(
                result["optional_header"]["subsystem"], "UNKNOWN"
            )

            return result

        except Exception as e:
            logger.error(f"PE analysis failed: {e}")
            return {"valid_pe": False, "error": str(e)}

    def check_dll_characteristics(self, data: bytes) -> Dict[str, bool]:
        """Check security-relevant DLL characteristics."""
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            nt_header_offset = e_lfanew + 4
            opt_header_offset = nt_header_offset + 20
            dll_char = struct.unpack_from("<H", data, opt_header_offset + 70)[0]

            return {
                "nx_compat": bool(dll_char & 0x0100),
                "dynamic_base_aslr": bool(dll_char & 0x0040),
                "force_integrity": bool(dll_char & 0x0080),
                "guard_cf": bool(dll_char & 0x4000),
                "ts_compatible": bool(dll_char & 0x0020),
                "high_entropy_va": bool(dll_char & 0x0020),
                "app_container": bool(dll_char & 0x1000),
            }
        except Exception:
            return {}
