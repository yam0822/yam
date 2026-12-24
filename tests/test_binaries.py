import struct
import unittest

from helpers import FLAG, likely, solve
from yam_ctf import binaries
from yam_ctf.binaries import _read_elf, _read_pe, describe, pwntools_template


def minimal_elf(bits=64, little=True, etype=2, machine=0x3E):
    """A hand-built ELF with a program header and one GNU_STACK entry (NX on)."""
    order = "<" if little else ">"
    ei = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if little else 2, 1]) + bytes(9)
    if bits == 64:
        phoff = 64
        header = ei + struct.pack(order + "HHIQQQIHHHHHH", etype, machine, 1, 0, phoff, 0, 0,
                                  64, 56, 1, 64, 0, 0)
        ph = struct.pack(order + "IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0x1000)
    else:
        phoff = 52
        header = ei + struct.pack(order + "HHIIIIIHHHHHH", etype, machine, 1, 0, phoff, 0, 0,
                                  52, 32, 1, 40, 0, 0)
        ph = struct.pack(order + "IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 6, 0x1000)
    return header + ph


def minimal_pe(nx=True, aslr=True):
    mz = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0xF0, 0)
    dll = (0x0100 if nx else 0) | (0x0040 if aslr else 0)
    opt = struct.pack("<H", 0x20B) + bytes(68) + struct.pack("<H", dll)
    return mz + coff + opt + bytes(0xF0 - len(opt))


class ElfHeaders(unittest.TestCase):
    def test_architectures(self):
        for bits, little, machine, arch in ((64, True, 0x3E, "x86-64"), (32, True, 0x03, "x86"),
                                            (64, False, 0x16, "PowerPC"), (64, True, 0xB7, "AArch64")):
            with self.subTest(arch):
                binary = _read_elf(minimal_elf(bits, little, machine=machine))
                self.assertEqual((binary.arch, binary.bits, binary.endian),
                                 (arch, bits, "little" if little else "big"))

    def test_nx_detected(self):
        self.assertFalse(_read_elf(minimal_elf()).exec_stack)

    def test_not_an_elf(self):
        self.assertIsNone(_read_elf(b"MZxx"))
        self.assertIsNone(_read_elf(b"\x7fELFzzzz"))


class PeHeaders(unittest.TestCase):
    def test_protections(self):
        self.assertEqual((_read_pe(minimal_pe()).pie, _read_pe(minimal_pe()).exec_stack),
                         (True, False))
        weak = _read_pe(minimal_pe(nx=False, aslr=False))
        self.assertEqual((weak.pie, weak.exec_stack), (False, True))


class Report(unittest.TestCase):
    def make(self, **changes):
        base = dict(arch="x86-64", bits=64, endian="little", kind="ELF", pie=False,
                    exec_stack=True, relro="partial", symbols=["main", "win"], imports=[b"gets", b"__stack_chk_fail"],
                    interesting=[])
        base.update(changes)
        return binaries.Binary(**base)

    def test_describe_points_out_the_essentials(self):
        lines = " ".join(describe(self.make(), ["/bin/sh", "flag.txt"]))
        self.assertIn("no PIE", lines)
        self.assertIn("executable stack", lines)
        self.assertIn("gets", lines)
        self.assertIn("win()", lines)
        self.assertIn("/bin/sh", lines)

    def test_canary_from_imports(self):
        lines = " ".join(describe(self.make(symbols=["main"], imports=[b"__stack_chk_fail"]), []))
        self.assertIn("canary", lines)

    def test_template_matches_the_binary(self):
        script = pwntools_template(self.make())
        self.assertIn("from pwn import", script)
        self.assertIn("win", script)
        compile(script, "template", "exec")  # it must at least be valid Python
        no_win = pwntools_template(self.make(symbols=["main"]))
        self.assertIn("ROP", no_win)

    def test_strings_are_scanned_for_flags(self):
        import base64
        data = minimal_elf() + b"\x00harmless\x00the key is " + base64.b64encode(FLAG) + b"\x00"
        self.assertEqual(likely(data), [FLAG.decode()])

    def test_notes_and_template_are_produced(self):
        report = solve(minimal_elf() + b"\x00win\x00")
        self.assertTrue(any("Protections" in n for n in report.notes))
        self.assertTrue(any(name == "exploit_template.py" for name, _ in report.extras))


if __name__ == "__main__":
    unittest.main()
