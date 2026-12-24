"""Which external tools exist, which are missing, and how to install them."""

from __future__ import annotations

import shutil
from typing import List, NamedTuple


class Tool(NamedTuple):
    command: str
    purpose: str
    apt: str = ""   # Debian/Ubuntu/Kali package
    other: str = ""  # how to install it when there is no package


USED_BY_YAM = [
    Tool("exiftool", "reads metadata", "libimage-exiftool-perl"),
    Tool("7z", "opens 7z, RAR and AES-encrypted ZIP files", "p7zip-full"),
    Tool("steghide", "finds data hidden in JPEG, BMP and WAV", "steghide"),
    Tool("pdftotext", "reads PDFs with unusual fonts", "poppler-utils"),
    Tool("ffmpeg", "reads MP3, Ogg and FLAC audio", "ffmpeg"),
    Tool("gobuster", "directory busting (yam bust)", "gobuster"),
]

BY_HAND = [
    Tool("file", "identifies files", "file"),
    Tool("strings", "text inside binaries", "binutils"),
    Tool("xxd", "hex viewer", "xxd"),
    Tool("binwalk", "finds files inside files", "binwalk"),
    Tool("foremost", "carves files", "foremost"),
    Tool("john", "cracks passwords", "john"),
    Tool("stegseek", "cracks steghide quickly", other="github.com/RickdeJager/stegseek"),
    Tool("zsteg", "hidden data in PNG/BMP", other="sudo gem install zsteg"),
    Tool("tshark", "network captures", "tshark"),
    Tool("sox", "spectrograms", "sox"),
    Tool("qpdf", "PDF structure", "qpdf"),
    Tool("olevba", "Office macros", other="pipx install oletools"),
    Tool("gdb", "debugger", "gdb"),
    Tool("ghidra", "decompiler", other="sudo apt install ghidra (Kali), or ghidra-sre.org"),
]


def missing(tools: List[Tool]) -> List[Tool]:
    return [tool for tool in tools if not shutil.which(tool.command)]


def apt_command(tools: List[Tool]) -> str:
    packages = list(dict.fromkeys(tool.apt for tool in tools if tool.apt))
    return "sudo apt install " + " ".join(packages) if packages else ""
