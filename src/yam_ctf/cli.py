"""Command line interface."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Iterable, List, Optional

from . import __version__, cheats, ciphers, decode, doctor, rsa, web
from .engine import Engine, Limits, Report
from .flags import Flag, FlagFinder
from .identify import identify, is_text

MAX_FILE = 64 * 1024 * 1024
WORDLIST = "/usr/share/seclists/Discovery/Web-Content/big.txt"

USAGE = """\
yam <file>            solve a challenge file automatically
yam decode "<text>"   undo encodings, including stacked ones
yam crypto "<text>"   break classical ciphers, XOR and weak RSA
yam web <url>         read-only recon on a web challenge
yam bust <url>        find hidden directories with gobuster
yam doctor            show missing tools and how to install them
yam cheat [type]      show a cheatsheet

Run any command with -h for its options. If a file shares its name with a
command, write it as ./decode"""


class YamError(Exception):
    """A problem to show the user without a traceback."""


# ---- Output ----

_COLORS = {"red": "31", "green": "1;32", "yellow": "33", "cyan": "36"}


def paint(text: str, color: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{_COLORS[color]}m{text}\033[0m"


def safe(text: str) -> str:
    """Escape control characters, so a challenge file cannot send any to the terminal."""
    return "".join(ch if ch.isprintable() or ch in "\n\t" else f"\\x{ord(ch):02x}" for ch in text)


def heading(text: str) -> None:
    print("\n" + paint(f"== {text} ==", "cyan"))


def route(steps: Iterable[str]) -> str:
    """Join steps, folding repeats: Base64 x3 -> hex."""
    folded: List[List] = []
    for step in steps:
        if folded and folded[-1][0] == step:
            folded[-1][1] += 1
        else:
            folded.append([step, 1])
    return safe(" -> ".join(s if n == 1 else f"{s} x{n}" for s, n in folded)).replace("\n", " ") or "in plain sight"


def preview(data: bytes, limit: int = 500) -> str:
    text = data.decode("utf-8", "replace").strip()
    return safe(text[:limit]) + ("..." if len(text) > limit else "")


def show_flags(flags: List[Flag], title: str, color: str) -> None:
    heading(title)
    for flag in flags:
        print(f"  {paint(safe(flag.text), color)}")
        print(f"    found: {route(flag.steps)}")


def show_sheet(category: str, name: str = "<file>") -> None:
    sheet = cheats.SHEETS[category]
    heading(sheet.title)
    for command in sheet.commands:
        print("  " + safe(command.replace("{f}", name)))
    absent = [t for t in sheet.tools if not shutil.which(t)]
    if absent:
        print(f"  Not installed: {', '.join(absent)} (see: yam doctor)")


# ---- Commands ----

def read_file(path: str) -> bytes:
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise YamError(f"not a regular file: {path}")
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE + 1)
    except OSError as err:
        raise YamError(f"cannot read {path}: {err.strerror}") from None
    if len(data) > MAX_FILE:
        print(f"Note: only the first {MAX_FILE >> 20} MB will be examined.")
        data = data[:MAX_FILE]
    return data


def finder_for(args: argparse.Namespace) -> FlagFinder:
    try:
        return FlagFinder(args.flag)
    except ValueError as err:
        raise YamError(str(err)) from None


def add_flag_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--flag", metavar="FORMAT",
                        help="flag format to look for, e.g. 'picoCTF{.*}' or a regex")


def cmd_solve(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="yam", usage="yam <file> [options]",
                                     description="Solve a challenge file. It is never executed.")
    parser.add_argument("file")
    add_flag_option(parser)
    parser.add_argument("--time", type=float, default=30, metavar="SECONDS",
                        help="time limit (default: 30)")
    parser.add_argument("-w", "--wordlist", metavar="FILE",
                        help="passwords to try (default: rockyou.txt if installed)")
    parser.add_argument("-o", "--output", metavar="DIR",
                        help="save every file found to a new folder")
    parser.add_argument("--all", action="store_true",
                        help="keep going after finding a flag, in case it is a decoy")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also show metadata and everything examined")
    args = parser.parse_args(argv)
    if not args.time > 0:
        raise YamError("--time must be more than 0")
    finder = finder_for(args)
    if args.wordlist and not os.path.isfile(args.wordlist):
        raise YamError(f"wordlist not found: {args.wordlist}")
    data = read_file(args.file)
    if args.output:
        try:
            os.makedirs(args.output)  # before the work, so a bad path fails at once
        except OSError as err:
            raise YamError(f"cannot create {args.output}: {err.strerror}") from None
    report = Engine(finder, Limits(seconds=args.time), args.wordlist, args.all).solve(data)
    show_report(report, args.file, len(data), args.verbose)
    if args.output:
        save_found(report, args.output)
    return 0


def save_found(report: Report, folder: str) -> None:
    """Save what was unpacked, under names that archives cannot influence much."""
    found = [(item.name, item.kind.ext, item.data) for item in report.examined[1:]]
    found += [(name, "", data) for name, data in report.extras]
    for number, (label, extension, data) in enumerate(found, 1):
        base = re.sub(r"[^A-Za-z0-9._-]", "_", re.split(r"[/\\]", label)[-1])[-60:].lstrip(".")
        name = f"{number:03}-{base}" if base else f"{number:03}.{extension}"
        with open(os.path.join(folder, name), "xb") as handle:
            handle.write(data)
    print(f"\nSaved {len(found)} file{'' if len(found) == 1 else 's'} to {safe(folder)}")


def show_report(report: Report, path: str, size: int, verbose: bool) -> None:
    print(f"{safe(path)}: {report.kind.name}, {size:,} bytes")
    for line in report.summary:
        print("  " + safe(line))
    likely, possible = report.likely(), report.possible()
    if likely:
        show_flags(likely[:20], "Likely flags" if len(likely) > 1 else "Likely flag", "green")
    elif possible:
        show_flags(possible[:5], "Possible flags (unfamiliar format)", "yellow")
    else:
        heading("No flag found")
    if report.decoded and (verbose or not likely):
        heading("Decoded text")
        for found in report.decoded[:None if verbose else 5]:
            print(f"  {preview(found.data, 200)}\n    found: {route(found.steps)}")
    if verbose:
        heading("Examined")
        for item in report.examined:
            print(f"  {item.kind.name}, {len(item.data):,} bytes: "
                  f"{route(item.steps) if item.steps else 'the original file'}")
        if report.metadata:
            heading("Metadata")
            print(safe(report.metadata.strip()))
    if report.notes:
        heading("Notes")
        for note in report.notes:
            print(f"  {safe(note)}")
    if not likely:
        print("\nTry these next:", end="")
        show_sheet(report.kind.category, shlex.quote(path))


def read_input(args: argparse.Namespace) -> bytes:
    if args.text is not None and args.file:
        raise YamError("give either text or --file, not both")
    if args.file:
        data = read_file(args.file)
    elif args.text is not None:
        data = args.text.encode("utf-8", "surrogateescape")
    else:
        data = sys.stdin.buffer.read(MAX_FILE)
    if not data.strip():
        raise YamError("nothing to decode")
    return data


def cmd_decode(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="yam decode",
                                     description="Undo encodings, including stacked ones.")
    parser.add_argument("text", nargs="?", help="text to decode (default: read standard input)")
    parser.add_argument("-f", "--file", help="read the text from a file")
    parser.add_argument("-o", "--output", metavar="FILE", help="save the best result to a new file")
    add_flag_option(parser)
    args = parser.parse_args(argv)
    data = read_input(args)

    result = decode.search(data.strip(), finder_for(args))
    likely = [f for f in result.flags if f.likely]
    if result.flags:
        show_flags(result.flags[:5], "Likely flag" if likely else "Possible flag",
                   "green" if likely else "yellow")
    if not likely:
        for found in result.decoded[:3]:
            heading(route(found.steps))
            if is_text(found.data):
                print(preview(found.data, 5000))
            else:
                print(f"{identify(found.data).name}, {len(found.data):,} bytes "
                      "(save it with -o FILE)")
        if not result.decoded and not result.flags:
            print("Nothing decoded. If it is a cipher, try: yam crypto")
    if not result.finished:
        print("Note: stopped early because there were too many possibilities.")
    if args.output:
        if not result.decoded:
            raise YamError("nothing was decoded, so nothing was saved")
        try:
            with open(args.output, "xb") as handle:
                handle.write(result.decoded[0].data)
        except FileExistsError:
            raise YamError(f"{args.output} already exists") from None
        except OSError as err:
            raise YamError(f"cannot write {args.output}: {err.strerror}") from None
        print(f"\nSaved to {safe(args.output)}")
    return 0


def cmd_crypto(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="yam crypto", description="Break Caesar, Atbash, affine, Vigenere, XOR "
        "and weak RSA. Give XOR data as hex, Base64 or a file, and RSA as 'n=... e=... c=...'.")
    parser.add_argument("text", nargs="?", help="ciphertext (default: read standard input)")
    parser.add_argument("-f", "--file", help="read the ciphertext from a file")
    parser.add_argument("-k", "--key", help="decrypt with this key instead of searching for it")
    add_flag_option(parser)
    args = parser.parse_args(argv)
    data = read_input(args).strip(b"\r\n")
    finder = finder_for(args)
    if args.key:
        result = ciphers.with_key(data, args.key, finder)
    else:
        values = rsa.read_values(data.decode("utf-8", "replace"))
        result = (rsa.solve(values, finder) if rsa.looks_like_rsa(values)
                  else ciphers.solve(data, finder))
    likely = [f for f in result.flags if f.likely]
    if result.flags:
        show_flags(result.flags[:5], "Likely flag" if likely else "Possible flag",
                   "green" if likely else "yellow")
    if not likely or args.key:
        for found in result.decoded[:3]:
            heading(route(found.steps))
            print(preview(found.data, 5000) if is_text(found.data)
                  else f"{identify(found.data).name}, {len(found.data):,} bytes")
    if not result.flags and not result.decoded:
        print("No luck. If you know or suspect the key, give it with -k. "
              "Longer ciphertext also helps.")
    return 0


def cmd_web(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="yam web", description="Read-only recon on a web challenge. Only sends GET requests, "
        "only to the host you name, and never submits a form or signs in. "
        "Use it only on sites you are allowed to test.")
    parser.add_argument("url")
    add_flag_option(parser)
    args = parser.parse_args(argv)
    finder = finder_for(args)
    findings, blobs, notes = web.recon(args.url, finder)
    for note in notes:
        print(safe(note))
    flags = [f for label, data in blobs for f in finder.scan(data, (label,))]
    flags = _rank_web(flags)
    if flags:
        show_flags(flags[:10], "Likely flag" if any(f.likely for f in flags) else "Possible flag",
                   "green" if any(f.likely for f in flags) else "yellow")
    if findings:
        heading("Worth a look")
        for finding in findings:
            print(f"  {safe(finding.where)}: {safe(finding.note)}")
    if not flags and not findings:
        print("\nNothing stood out. Try a directory scan: yam bust " + shlex.quote(args.url))
    return 0


def _rank_web(flags):
    from .engine import _rank
    return _rank(flags)


def cmd_bust(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="yam bust", description="Find hidden directories with gobuster. "
        "Only scan sites you have permission to test.")
    parser.add_argument("url")
    parser.add_argument("-w", "--wordlist", default=WORDLIST)
    args = parser.parse_args(argv)
    if not shutil.which("gobuster"):
        raise YamError("gobuster is not installed. Try: sudo apt install gobuster")
    if not os.path.isfile(args.wordlist):
        raise YamError(f"wordlist not found: {args.wordlist}\n"
                       "Try: sudo apt install seclists (Kali), or choose one with -w")
    return subprocess.run(["gobuster", "dir", f"--url={args.url}",
                           f"--wordlist={args.wordlist}", "-b", "404"]).returncode


def cmd_doctor(argv: List[str]) -> int:
    argparse.ArgumentParser(prog="yam doctor",
                            description="Show missing tools and how to install them."
                            ).parse_args(argv)
    print(f"yam {__version__}, Python {sys.version.split()[0]}")
    for title, tools in (("Used by yam", doctor.USED_BY_YAM),
                         ("Useful by hand", doctor.BY_HAND)):
        heading(title)
        for tool in tools:
            found = shutil.which(tool.command)
            mark = paint("ok     ", "green") if found else paint("missing", "red")
            print(f"  {mark}  {tool.command:<10} {tool.purpose}")
    absent = doctor.missing(doctor.USED_BY_YAM + doctor.BY_HAND)
    if absent:
        heading("Install what is missing (Debian, Ubuntu, Kali)")
        if doctor.apt_command(absent):
            print("  " + doctor.apt_command(absent))
        for tool in absent:
            if tool.other:
                print(f"  {tool.command}: {tool.other}")
    return 0


def cmd_cheat(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="yam cheat", description="Show a cheatsheet.")
    parser.add_argument("type", nargs="?", choices=sorted(cheats.SHEETS))
    args = parser.parse_args(argv)
    if args.type:
        show_sheet(args.type)
    else:
        print("Cheatsheets: " + ", ".join(sorted(cheats.SHEETS)))
    return 0


COMMANDS = {"decode": cmd_decode, "crypto": cmd_crypto, "web": cmd_web, "bust": cmd_bust,
            "doctor": cmd_doctor, "cheat": cmd_cheat}


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0 if argv else 2
    if argv[0] in ("-V", "--version"):
        print(f"yam {__version__}")
        return 0
    try:
        if argv[0] in COMMANDS:
            return COMMANDS[argv[0]](argv[1:])
        return cmd_solve(argv)
    except YamError as err:
        print(f"yam: {safe(str(err))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # e.g. piped into head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
