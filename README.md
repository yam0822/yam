# yam

yam solves beginner CTF challenges and gives you a head start on harder ones. Point it at a file and
it works out what the file is, searches it for flags, undoes any encodings, and repeats on whatever
it finds. When it gets stuck, it tells you what to try next. It never runs the challenge file.

```console
$ yam message.txt
message.txt: text, 29 bytes

== Likely flag ==
  picoCTF{layers}
    found: Base64 x2
```

## Install

You need Git and Python 3.9 or newer. This installs yam to `~/.local` without sudo; run it again to
update.

```bash
wget -O yam_installer.sh https://raw.githubusercontent.com/yam0822/yam/main/yam_installer.sh
bash yam_installer.sh
```

Some checks use other tools when you have them (`exiftool`, `7z`, `steghide`, `pdftotext`, `ffmpeg`).
Run `yam doctor` to see what is missing and how to install it.

## Commands

| Command | What it does |
|---|---|
| `yam <file>` | Solve a challenge file automatically |
| `yam decode "<text>"` | Undo encodings, including stacked ones |
| `yam crypto "<text>"` | Break classical ciphers, XOR and weak RSA (`-k KEY` if you know the key) |
| `yam web <url>` | Read-only recon on a web challenge |
| `yam bust <url>` | Find hidden directories with gobuster |
| `yam doctor` | Show missing tools and how to install them |
| `yam cheat [type]` | Show a cheatsheet, e.g. `yam cheat pcap` |

Run any command with `-h` for its options. `yam decode` and `yam crypto` also read from a file with
`-f` or from standard input.

By default yam recognises common flag formats such as `picoCTF{...}`, `flag{...}` and `HTB{...}`. Use
`--flag 'USF{.*}'` for another one.

`yam web` only sends GET requests, only to the host you name, and never submits a form or signs in.
Use it, and `yam bust`, only on sites you are allowed to test.

## What `yam <file>` handles

| Type | Checks |
|---|---|
| Encodings | Base64/32/85, Ascii85, hex, binary, decimal, octal, Morse, URL, HTML entities, ROT13, reversed |
| Archives | Nested ZIP, tar, gzip, bzip2, xz, 7z and RAR; fake encryption; weak passwords |
| Images | Metadata, hidden and appended files, pixel bits, steghide, broken or resized PNG and JPEG |
| Audio | Pixel bits of WAV samples, steghide, Morse code, and a spectrogram to look at |
| Documents | PDF text and streams, Office text, VBA macros |
| Network captures | Rebuilt TCP streams, HTTP files, plaintext logins, data smuggled in DNS or ICMP |
| Crypto | Caesar, Atbash, affine, Vigenere, single- and repeating-key XOR, weak RSA |
| Executables | checksec-style protections, risky calls, interesting strings, a pwntools starter script |

For passwords it tries words found in the challenge, then common ones, then `rockyou.txt` if present.

| Option | What it does |
|---|---|
| `-o DIR` | Save every file it found to a new folder |
| `-w FILE` | Use your own password wordlist |
| `--time 120` | Search for longer than the default 30 seconds |
| `--all` | Keep going after a flag, in case it is a decoy |
| `-v` | Show metadata and everything it examined |

## Develop

yam has no Python dependencies. Run it with `bin/yam` and test it with `python3 tests/run.py`. To
teach it something new, add a decoder to `ENCODINGS` in `src/yam_ctf/decode.py`, or a function marked
`@check` like those in `src/yam_ctf/images.py`.

## Disclaimer

yam is for education, CTFs and forensics in controlled environments. Check that your competition
allows automated tools, only test sites you have permission to, and open unknown files in a VM.
