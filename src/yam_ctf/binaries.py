"""Static triage of ELF and PE executables: never run, only read.

Reports the mitigations (as checksec does), the risky library calls, and the
strings worth a look, then writes a pwntools starter script. The point is to
save the first ten minutes of a pwn or reversing challenge, not to exploit
anything: yam parses the headers and never executes the file.
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, NamedTuple, Optional, Tuple

from .engine import Engine, Item, check

# Library calls worth pointing out, and why, grouped roughly by what they enable.
RISKY = {
    b"gets": "no bounds check: classic stack overflow",
    b"strcpy": "no bounds check",
    b"strcat": "no bounds check",
    b"sprintf": "no bounds check",
    b"scanf": "check the format: %s has no bounds",
    b"system": "runs a shell command",
    b"execve": "runs a program",
    b"popen": "runs a shell command",
    b"printf": "possible format-string bug if the format is attacker-controlled",
    b"fprintf": "possible format-string bug",
    b"memcpy": "overflow if the length is attacker-controlled",
    b"malloc": "heap challenge?",
    b"free": "heap challenge? watch for use-after-free or double free",
    b"mprotect": "may make memory executable",
}

# Strings that often matter in a challenge.
INTERESTING = re.compile(
    rb"(?i)/bin/sh|/bin/bash|\bsh\b|flag(?:\.txt)?|password|passwd|secret|key|token|"
    rb"admin|debug|backdoor|win|/etc/passwd|\.\./|%[ds]|cat \S|nc \S|http://\S|https://\S")


class Binary(NamedTuple):
    arch: str
    bits: int
    endian: str          # "little" or "big"
    kind: str            # "ELF" or "PE"
    pie: Optional[bool]
    exec_stack: Optional[bool]
    relro: str           # "full", "partial" or "none" (ELF only)
    symbols: List[str]
    imports: List[bytes]
    interesting: List[str]


# ---- ELF ----

_MACHINES = {0x03: ("x86", 32), 0x3E: ("x86-64", 64), 0x28: ("ARM", 32), 0xB7: ("AArch64", 64),
             0x08: ("MIPS", 32), 0xF3: ("RISC-V", 64), 0x14: ("PowerPC", 32), 0x16: ("PowerPC", 64)}


def _read_elf(data: bytes) -> Optional[Binary]:
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2):
        return None
    bits = 32 if data[4] == 1 else 64
    endian = "little" if data[5] == 1 else "big"
    order = "<" if endian == "little" else ">"
    machine = struct.unpack(order + "H", data[18:20])[0]
    arch, arch_bits = _MACHINES.get(machine, (f"machine {machine:#x}", bits))
    elf_type = struct.unpack(order + "H", data[16:18])[0]

    phoff, size, count = _elf_program_header(data, order, bits)
    exec_stack, relro = None, "none"
    has_bind_now = False
    for i in range(count):
        entry = data[phoff + i * size:phoff + (i + 1) * size]
        if len(entry) < size:
            break
        kind = struct.unpack(order + "I", entry[:4])[0]
        flags = struct.unpack(order + "I", entry[4:8] if bits == 64 else entry[24:28])[0]
        if kind == 0x6474E551:            # GNU_STACK
            exec_stack = bool(flags & 1)
        elif kind == 0x6474E552:          # GNU_RELRO
            relro = "partial"
    dynamic = _elf_dynamic(data, order, bits)
    has_bind_now = any(
        tag == 24                                     # DT_BIND_NOW
        or (tag == 30 and value & 0x8)                # DT_FLAGS & DF_BIND_NOW
        or (tag == 0x6ffffffb and value & 0x1)        # DT_FLAGS_1 & DF_1_NOW
        for tag, value in dynamic)
    if relro == "partial" and has_bind_now:
        relro = "full"

    symbols, imports = _elf_symbols(data, order, bits)
    # An ELF executable of type DYN is position-independent (a PIE).
    pie = elf_type == 3
    return Binary(arch, arch_bits, endian, "ELF", pie, exec_stack, relro, symbols, imports, [])


def _elf_program_header(data: bytes, order: str, bits: int) -> Tuple[int, int, int]:
    if bits == 64:
        phoff = struct.unpack(order + "Q", data[32:40])[0]
        size, count = struct.unpack(order + "HH", data[54:58])
    else:
        phoff = struct.unpack(order + "I", data[28:32])[0]
        size, count = struct.unpack(order + "HH", data[42:46])
    return phoff, size, min(count, 100)


def _elf_sections(data: bytes, order: str, bits: int) -> List[Tuple[int, int, int, int]]:
    """(name offset, type, file offset, size) for each section."""
    if bits == 64:
        shoff = struct.unpack(order + "Q", data[40:48])[0]
        size, count = struct.unpack(order + "HH", data[58:62])
    else:
        shoff = struct.unpack(order + "I", data[32:36])[0]
        size, count = struct.unpack(order + "HH", data[46:50])
    out = []
    for i in range(min(count, 200)):
        entry = data[shoff + i * size:shoff + (i + 1) * size]
        if len(entry) < size or size < (64 if bits == 64 else 40):
            break
        name, kind = struct.unpack(order + "II", entry[:8])
        if bits == 64:
            offset, length = struct.unpack(order + "QQ", entry[24:40])
        else:
            offset, length = struct.unpack(order + "II", entry[16:24])
        out.append((name, kind, offset, length))
    return out


def _elf_dynamic(data: bytes, order: str, bits: int) -> List[Tuple[int, int]]:
    word = order + ("Q" if bits == 64 else "I")
    step = 16 if bits == 64 else 8
    for _, kind, offset, length in _elf_sections(data, order, bits):
        if kind == 6:  # SHT_DYNAMIC
            out = []
            for pos in range(offset, min(offset + length, len(data)) - step + 1, step):
                tag, value = struct.unpack(word + word[1], data[pos:pos + step])
                out.append((tag, value))
                if tag == 0:
                    break
            return out
    return []


def _section_name(data, order, bits):
    """The index and byte size of each section header entry."""
    if bits == 64:
        shoff = struct.unpack(order + "Q", data[40:48])[0]
        size, count = struct.unpack(order + "HH", data[58:62])
    else:
        shoff = struct.unpack(order + "I", data[32:36])[0]
        size, count = struct.unpack(order + "HH", data[46:50])
    return shoff, size, min(count, 200)


def _section_link(data, order, bits, index):
    """sh_link of section `index`: for a symbol table, its string table."""
    shoff, size, count = _section_name(data, order, bits)
    if index >= count:
        return 0
    entry = data[shoff + index * size:shoff + (index + 1) * size]
    return struct.unpack(order + "I", entry[40:44] if bits == 64 else entry[24:28])[0]


def _elf_symbols(data: bytes, order: str, bits: int) -> Tuple[List[str], List[bytes]]:
    sections = _elf_sections(data, order, bits)
    names, imports, seen = [], [], set()
    entry_size = 24 if bits == 64 else 16
    for index, (_, kind, offset, length) in enumerate(sections):
        if kind not in (2, 11):  # SYMTAB, DYNSYM
            continue
        link = _section_link(data, order, bits, index)
        strtab = (data[sections[link][2]:sections[link][2] + sections[link][3]]
                  if link < len(sections) else b"")
        for pos in range(offset, min(offset + length, len(data)) - entry_size + 1, entry_size):
            entry = data[pos:pos + entry_size]
            name_off = struct.unpack(order + "I", entry[:4])[0]
            if bits == 64:
                info, value = entry[4], struct.unpack(order + "Q", entry[8:16])[0]
            else:
                value, info = struct.unpack(order + "I", entry[4:8])[0], entry[12]
            name = _c_string(strtab, name_off)
            if not name or name in seen:
                continue
            seen.add(name)
            if (info & 0xF) == 2:  # STT_FUNC
                if value:
                    names.append(name.decode("utf-8", "replace"))
                else:
                    imports.append(name)  # an undefined symbol: a library call
    return names, imports


def _c_string(data: bytes, offset: int) -> bytes:
    if offset >= len(data):
        return b""
    end = data.find(b"\x00", offset)
    return data[offset:end if end >= 0 else len(data)]


# ---- PE ----

def _read_pe(data: bytes) -> Optional[Binary]:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        return None
    machine, _, _, _, _, opt_size, _ = struct.unpack("<HHIIIHH", data[pe + 4:pe + 24])
    arch, bits = {0x14C: ("x86", 32), 0x8664: ("x86-64", 64),
                  0x1C0: ("ARM", 32), 0xAA64: ("AArch64", 64)}.get(machine, ("?", 32))
    opt = pe + 24
    magic = struct.unpack("<H", data[opt:opt + 2])[0]
    bits = 64 if magic == 0x20B else 32
    dll_flags = struct.unpack("<H", data[opt + 70:opt + 72])[0]
    pie = bool(dll_flags & 0x0040)          # DYNAMIC_BASE (ASLR)
    nx = bool(dll_flags & 0x0100)           # NX_COMPAT
    imports = _pe_imports(data)
    return Binary(arch, bits, "little", "PE", pie, not nx, "n/a", [], imports, [])


def _pe_imports(data: bytes) -> List[bytes]:
    found = []
    for name in RISKY:
        if re.search(rb"[\x00-\x20]" + re.escape(name) + rb"\x00", data):
            found.append(name)
    return found


# ---- Check ----

@check("executable")
def triage(engine: Engine, item: Item) -> None:
    if item.kind.ext == "exe":
        binary = _read_pe(item.data)
    elif item.kind.ext == "elf":
        binary = _read_elf(item.data)
    else:
        return
    if not binary:
        return
    strings = sorted({m.group().decode("utf-8", "replace")
                      for m in re.finditer(rb"[\x20-\x7e]{4,}", item.data)
                      if INTERESTING.search(m.group())})
    report = describe(binary, strings)
    engine.report.summary += report
    for line in report:
        engine.report.note(line)
    # The visible strings can still hold an encoded flag.
    engine.add(b"\n".join(s.encode() for s in strings), item.steps + ("interesting strings",))
    engine.report.extras.append(("exploit_template.py", pwntools_template(binary).encode()))
    engine.report.note("Wrote a pwntools starter script; save it with -o.")


def describe(binary: Binary, strings: List[str]) -> List[str]:
    out = [f"{binary.kind} {binary.bits}-bit {binary.arch} ({binary.endian}-endian)"]
    guard = []
    guard.append("PIE" if binary.pie else "no PIE (fixed load address)")
    if binary.exec_stack is not None:
        guard.append("executable stack (NX off)" if binary.exec_stack else "NX")
    if binary.relro not in ("none", "n/a"):
        guard.append(f"{binary.relro} RELRO")
    if b"__stack_chk_fail" in binary.imports or "__stack_chk_fail" in binary.symbols:
        guard.append("stack canary")
    out.append("Protections: " + ", ".join(guard))
    risky = [name for name in binary.imports if name in RISKY]
    if risky:
        out.append("Risky calls: " + ", ".join(f"{name.decode()} ({RISKY[name]})" for name in risky))
    for label, name in (("win function", "win"), ("win function", "get_flag"),
                        ("shell helper", "shell")):
        if name in binary.symbols:
            out.append(f"Found a {label}: {name}() — jumping to it may be the whole challenge.")
    if strings:
        out.append("Interesting strings: " + ", ".join(repr(s) for s in strings[:8])
                   + (" ..." if len(strings) > 8 else ""))
    return out


def pwntools_template(binary: Binary) -> str:
    """A starting point for a pwn challenge. yam never runs the binary; you do."""
    has_win = any(name in binary.symbols for name in ("win", "get_flag"))
    has_canary = b"__stack_chk_fail" in binary.imports or "__stack_chk_fail" in binary.symbols
    return f'''#!/usr/bin/env python3
# Starter script written by yam. Review it before running anything.
# yam itself never executed the binary.
from pwn import *

exe = ELF("./challenge")            # <- set the real filename
context.binary = exe
context.terminal = ["tmux", "splitw", "-h"]


def start():
    if args.REMOTE:                 # run with REMOTE HOST=... PORT=...
        return remote(args.HOST, int(args.PORT))
    if args.GDB:
        return gdb.debug(exe.path, gdbscript="b main\\nc")
    return process(exe.path)


io = start()

# Notes from yam:
#   arch:        {binary.arch} ({binary.bits}-bit)
#   PIE:         {"yes - leak an address before using exe addresses" if binary.pie else "no - addresses are fixed"}
#   NX:          {"off - shellcode on the stack may run" if binary.exec_stack else "on - reuse existing code (ROP)"}
#   canary:      {"yes - leak or avoid it" if has_canary else "no"}
{"#   win():       exe.symbols['win'] - try redirecting execution there first." if has_win else "#   no win() found - you likely need a ROP chain or a shell."}

# A overflow often starts like this. Find the real offset with a cyclic pattern:
#   io.sendline(cyclic(200)); then in gdb: cyclic_find(<crash value>)
offset = 0  # <- fill in

payload = flat({{
    offset: {"exe.symbols['win']" if has_win else "0  # <- target address"},
}})
io.sendline(payload)
io.interactive()
'''
