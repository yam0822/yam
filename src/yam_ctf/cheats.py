"""Cheatsheets: what to try by hand when yam gets stuck. {f} becomes the file name."""

from __future__ import annotations

from typing import List, NamedTuple


class Sheet(NamedTuple):
    title: str
    tools: List[str]
    commands: List[str]


SHEETS = {
    "executable": Sheet(
        "Executables and binaries",
        ["ghidra", "gdb", "xxd", "checksec", "radare2", "objdump", "readelf", "strings",
         "strace", "ltrace"],
        ["file {f}", "strings -a -n 4 {f}", "checksec --file={f}", "readelf -a {f}",
         "objdump -d -M intel {f}", "xxd -g1 -l 512 {f}",
         "ghidra    (decompile it)", "gdb -q --args {f}    (runs it: use a VM)"]),
    "pcap": Sheet(
        "Network captures",
        ["wireshark", "tshark", "tcpdump", "jq", "foremost"],
        ["tshark -r {f} -q -z io,phs", "tshark -r {f} -q -z conv,tcp",
         "tshark -r {f} -Y http -T fields -e http.host -e http.request.uri",
         "tshark -r {f} -q -z follow,tcp,ascii,0", "tshark -r {f} --export-objects http,out/",
         "tcpdump -r {f} -nn -tttt"]),
    "pdf": Sheet(
        "PDF documents",
        ["pdfid.py", "pdf-parser.py", "mutool", "qpdf", "pdftotext", "exiftool"],
        ["pdftotext {f} -", "pdfid.py {f}", "pdf-parser.py -s /JavaScript {f}",
         "qpdf --qdf --object-streams=disable {f} out.pdf", "mutool extract {f}"]),
    "image": Sheet(
        "Images and steganography",
        ["exiftool", "identify", "binwalk", "zsteg", "steghide", "stegsolve"],
        ["exiftool -a -G1 -s {f}", "binwalk -e {f}", "zsteg -a {f}    (PNG and BMP)",
         "steghide extract -sf {f}    (JPEG; try an empty password)", "identify -verbose {f}",
         "stegsolve    (look through the colour planes)"]),
    "archive": Sheet(
        "Archives",
        ["unzip", "7z", "tar", "unrar", "binwalk", "john"],
        ["7z l -slt {f}", "7z x {f}", "unzip -l {f}", "tar -tvf {f}",
         "zip2john {f} > hash.txt && john --wordlist=rockyou.txt hash.txt"]),
    "media": Sheet(
        "Audio and video",
        ["ffprobe", "mediainfo", "ffmpeg", "exiftool", "sox"],
        ["mediainfo {f}", "ffprobe -show_format -show_streams {f}",
         "sox {f} -n spectrogram -o spectrogram.png",
         "ffmpeg -i {f} -vf \"select=eq(pict_type\\,I)\" -vsync 0 frame%03d.png"]),
    "office": Sheet(
        "Office documents and macros",
        ["olevba", "oledump.py", "7z", "strings", "exiftool"],
        ["olevba {f}", "oledump.py {f}", "7z x {f}    (docx/xlsx/pptx are ZIP files)"]),
    "text": Sheet(
        "Text and encodings",
        ["grep", "xxd", "base64", "tr"],
        ["yam decode -f {f}", "grep -anE 'flag|ctf|key|pass' {f}", "xxd {f} | head",
         "CyberChef    (its Magic recipe is good for unusual encodings)",
         "dcode.fr/cipher-identifier    (for classical ciphers)"]),
    "compressed": Sheet(
        "Compressed data",
        ["gzip", "bzip2", "xz", "zstd", "7z", "binwalk"],
        ["zcat {f}", "bzcat {f}", "xzcat {f}", "zstdcat {f}", "7z x {f}", "binwalk {f}"]),
    "unknown": Sheet(
        "Unknown files",
        ["file", "exiftool", "strings", "xxd", "binwalk", "foremost"],
        ["file {f}", "xxd {f} | head    (compare the first bytes with known signatures)",
         "strings -a -n 4 {f}", "binwalk {f}", "foremost -i {f} -o carved/"]),
}
