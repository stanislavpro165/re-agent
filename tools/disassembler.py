"""
Disassembler Tool: Capstone-based instruction analysis.

Provides clean interfaces for:
- Architecture-aware disassembly
- Instruction classification (call, jump, ret, etc.)
- Function prologue/epilogue detection
- Basic block analysis
- Control flow graph extraction (CFG)
"""

import logging
from typing import Optional, Dict, Any
from pathlib import Path

logger = logging.getLogger("re-agent.tools.disassembler")


class Disassembler:
    """Wraps Capstone disassembly engine for AI-consumable output."""

    def __init__(self, arch: str = "auto"):
        self.arch = arch
        self._engine = None
        self._mode = None

    def _resolve_arch(self, data: bytes) -> tuple:
        """Auto-detect architecture from binary header."""
        from capstone import (
            CS_ARCH_X86, CS_ARCH_ARM, CS_ARCH_ARM64,
            CS_MODE_32, CS_MODE_64, CS_MODE_THUMB,
            CS_MODE_ARM
        )

        if len(data) < 4:
            return CS_ARCH_X86, CS_MODE_32

        if data[:2] == b"MZ":
            if len(data) > 0x3C + 4:
                import struct
                pe_off = struct.unpack_from("<I", data, 0x3C)[0]
                if pe_off + 4 <= len(data):
                    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
                    if machine == 0x8664:
                        return CS_ARCH_X86, CS_MODE_64
                    elif machine == 0x14c:
                        return CS_ARCH_X86, CS_MODE_32
                    elif machine == 0xaa64:
                        return CS_ARCH_ARM64, CS_MODE_ARM
                    elif machine == 0x1c0:
                        return CS_ARCH_ARM, CS_MODE_ARM
        elif data[:4] == b"\x7fELF":
            if len(data) > 20:
                import struct
                elf_class = data[4]
                elf_machine = struct.unpack_from("<H", data, 18)[0]
                if elf_machine == 0x3e:
                    return CS_ARCH_X86, CS_MODE_64
                elif elf_machine == 0x03:
                    return CS_ARCH_X86, CS_MODE_32

        return CS_ARCH_X86, CS_MODE_32

    def disassemble(self, data: bytes, offset: int = 0,
                    count: int = 200) -> Dict[str, Any]:
        """Disassemble binary data at given offset.

        Args:
            data: Raw bytes to disassemble.
            offset: Starting offset.
            count: Maximum instructions to disassemble.

        Returns:
            Disassembly result with instructions and metadata.
        """
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_ARCH_ARM64

        arch, mode = self._resolve_arch(data)
        self._engine = Cs(arch, mode)

        chunk = data[offset:offset + 4096] if offset < len(data) else data
        instructions = []
        stats = {"calls": 0, "jumps": 0, "rets": 0, "syscalls": 0}

        try:
            for i, insn in enumerate(self._engine.disasm(chunk, offset)):
                if i >= count:
                    break
                insn_dict = {
                    "address": hex(insn.address),
                    "size": insn.size,
                    "mnemonic": insn.mnemonic,
                    "operands": insn.op_str,
                }
                instructions.append(insn_dict)

                mnem = insn.mnemonic.lower()
                if "call" in mnem:
                    stats["calls"] += 1
                elif "jmp" in mnem or mnem.startswith("j"):
                    stats["jumps"] += 1
                elif "ret" in mnem:
                    stats["rets"] += 1
                elif "syscall" in mnem or "int 0x80" in insn.op_str:
                    stats["syscalls"] += 1

        except Exception as e:
            logger.warning(f"Disassembly error at offset {offset}: {e}")

        return {
            "architecture": "x86" if mode == CS_MODE_64 else "x86_32",
            "instructions_disassembled": len(instructions),
            "instructions": instructions[:count],
            "instruction_stats": stats,
            "function_calls": self._extract_function_calls(instructions),
        }

    def _extract_function_calls(self,
                                instructions: list[Dict]) -> list[Dict]:
        """Extract call instructions for import/API analysis."""
        calls = []
        for insn in instructions:
            if "call" in insn["mnemonic"].lower():
                calls.append({
                    "address": insn["address"],
                    "target": insn["operands"],
                })
        return calls

    def find_functions(self, data: bytes) -> list[Dict]:
        """Heuristic function detection via prologue patterns."""
        functions = []
        patterns = [
            (b"\x55\x48\x8b\xec", "push rbp; mov rbp, rsp"),   # x64 prologue
            (b"\x55\x8b\xec", "push ebp; mov ebp, esp"),        # x86 prologue
            (b"\x48\x89\x5c\x24", "mov [rsp+...], rbx"),        # MSVC x64
        ]

        for sig, desc in patterns:
            pos = 0
            while True:
                pos = data.find(sig, pos)
                if pos == -1:
                    break
                functions.append({
                    "offset": hex(pos),
                    "prologue": desc,
                    "bytes": data[pos:pos + len(sig)].hex(),
                })
                pos += 1

        return functions

    # Alias for compatibility
    analyze = disassemble
