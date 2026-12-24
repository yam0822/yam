"""Candidate passwords, most promising first."""

from __future__ import annotations

import os
from typing import Iterable, Iterator, Optional

WORDLISTS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/john/password.lst",
]

COMMON = """
password 123456 12345678 1234 12345 123456789 1234567890 1234567 qwerty abc123 password1
password123 passw0rd p@ssw0rd P@ssw0rd Password Password1 Password123 admin admin123 root toor
letmein welcome monkey dragon master sunshine princess football baseball iloveyou trustno1
superman batman shadow michael jordan hunter hunter2 secret secret123 hidden test test123 guest
default changeme infected malware virus ctf CTF flag picoCTF picoctf pico hacker hacker123 hack
hackme steg stego steganography steghide forensics crypto cipher key lemon vigenere enigma caesar
matrix neo love hello hello123 world ninja starwars pokemon cheese chocolate banana orange apple
computer internet linux kali ubuntu windows python 000000 111111 123123 654321 666666 696969
888888 987654321 1q2w3e4r 1qaz2wsx qwerty123 qwertyuiop asdfgh asdf zxcvbn zxcvbnm q1w2e3r4 0000
1111 2580 1337 31337 4242 42 a x
""".split()


def find_wordlist(chosen: Optional[str]) -> Optional[str]:
    if chosen:
        return chosen
    return next((path for path in WORDLISTS if os.path.isfile(path)), None)


def candidates(clues: Iterable[str], wordlist: Optional[str] = None) -> Iterator[bytes]:
    """No password, words from the challenge, common passwords, then the wordlist."""
    seen = {b""}
    yield b""
    for word in [*clues, *COMMON]:
        raw = word.encode("utf-8", "replace")
        if raw not in seen:
            seen.add(raw)
            yield raw
    path = find_wordlist(wordlist)
    if path:
        with open(path, "rb") as handle:
            for line in handle:
                line = line.rstrip(b"\r\n")
                if line and line not in seen:
                    yield line
