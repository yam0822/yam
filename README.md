# yam

yam solves beginner CTF challenges and gives you a head start on harder ones. Point it at a file and
it works out what the file is, looks for flags, undoes encodings, and repeats on whatever it finds.
If it gets stuck, it shows what to try next.

It never runs the challenge file.

> Version 2 is being built in stages. It covers encodings, metadata, archives, images, audio, documents, network captures, crypto,
> executables and web recon.

## Install or update

You need Git and Python 3.9 or newer.

```bash
wget -O yam_installer.sh https://raw.githubusercontent.com/yam0822/yam/main/yam_installer.sh
bash yam_installer.sh
```

This installs yam to `~/.local`, without sudo. Run it again to update.

Coming from version 1? Download the installer again, because the old one cannot install this version.

Some checks use other tools if you have them: `exiftool` for metadata, `7z` for 7z, RAR and AES
archives, `steghide` for hidden data, `pdftotext` for PDFs and `ffmpeg` for audio. Run `yam doctor` to see what is missing.

## Use

### Solve a file

```console
$ yam message.txt
message.txt: text, 29 bytes

== Likely flag ==
  picoCTF{layers}
    found: Base64 x2
```

By default yam recognises common formats such as `picoCTF{...}`, `flag{...}` and `HTB{...}`. If your
competition uses another one, say so:

```bash
yam message.txt --flag 'USF{.*}'
```

What it looks for, besides encodings:

| Type | Checks |
|---|---|
| Archives | Nested ZIP, tar, gzip, bzip2, xz, 7z and RAR; fake encryption; weak passwords |
| Images | Metadata, hidden files, data after the end, low bits of the pixels, steghide, broken PNG and JPEG headers, PNGs with the wrong size |
| Audio | Low bits of WAV samples, steghide, Morse code, and a spectrogram to look at |
| Documents | Hidden PDF text and streams, Office text, and VBA macros |
| Network captures | Rebuilt TCP streams, HTTP files, plaintext logins, and data smuggled in DNS or ICMP |
| Crypto | Caesar, Atbash, affine, Vigenere, single-byte and repeating-key XOR, weak RSA |
| Executables | checksec-style protections, risky calls, interesting strings, a pwntools starter script |

For passwords, yam tries words found in the challenge, then common ones, then `rockyou.txt` if it is
installed. Useful options:

| Option | What it does |
|---|---|
| `-o DIR` | Saves every file it found to a new folder |
| `-w FILE` | Uses your own wordlist |
| `--time 120` | Searches for longer than 30 seconds |
| `--all` | Keeps going after finding a flag, in case it is a decoy |
| `-v` | Shows metadata and everything it examined |

### Decode text

```console
$ yam decode "aGVsbG8gd29ybGQ="

== Base64 ==
hello world
```

It handles Base64, Base32, Base85, Ascii85, hex, binary, decimal, octal, Morse code, URL encoding,
HTML entities, ROT13 and reversed text, in any combination. Use `-f` to read from a file and `-o` to
save the result.

### Recon a web challenge

```console
$ yam web http://localhost:8000
http://localhost:8000 -> 200
/robots.txt exists (41 bytes)

== Worth a look ==
  HTML comment: TODO remove the debug endpoint /admin
```

`yam web` only sends GET requests, only to the host you name, and never submits a form or signs
in. Use it only on sites you are allowed to test.

### Break ciphers

```console
$ yam crypto "wpjvJAM{dlss_kvul}"

== Likely flag ==
  picoCTF{well_done}
    found: Caesar, shift 7
```

If you already have the key, add `-k KEY`. Give XOR data as hex or Base64, and RSA as
`"n=... e=... c=..."` or a file with `-f`.

### Other commands

| Command | What it does |
|---|---|
| `yam doctor` | Shows missing tools and how to install them |
| `yam cheat [type]` | Shows a cheatsheet, such as `yam cheat pcap` |
| `yam bust <url>` | Finds hidden directories with gobuster |

## Develop

yam has no Python dependencies. Run it with `bin/yam`, and test it with:

```bash
python3 tests/run.py
```

To teach yam something new, add a decoder to `ENCODINGS` in `src/yam_ctf/decode.py`, or a function
marked `@check` like those in `src/yam_ctf/images.py`.

## Disclaimer

yam is for education, CTFs and forensics in controlled environments. Check that your competition
allows automated tools, and only scan sites you have permission to test. Open unknown files in a VM.
