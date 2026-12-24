# yam

yam solves beginner CTF challenges and gives you a head start on harder ones. Point it at a file and
it works out what the file is, looks for flags, undoes encodings, and repeats on whatever it finds.
If it gets stuck, it shows what to try next.

It never runs the challenge file.

> Version 2 is being built in stages. This first stage covers encodings, metadata, text hidden in
> files, and gzip, bzip2 and xz data. Archives, image steganography, crypto, network captures and
> web challenges come next.

## Install or update

You need Git and Python 3.9 or newer.

```bash
wget -O yam_installer.sh https://raw.githubusercontent.com/yam0822/yam/main/yam_installer.sh
bash yam_installer.sh
```

This installs yam to `~/.local`, without sudo. Run it again to update.

Coming from version 1? Download the installer again, because the old one cannot install this version.

`exiftool` is optional but recommended, since yam uses it to read metadata. Run `yam doctor` to see
what else is worth installing.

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

Add `-v` to see metadata and everything yam examined, or `--time 120` to let it search for longer.

### Decode text

```console
$ yam decode "aGVsbG8gd29ybGQ="

== Base64 ==
hello world
```

It handles Base64, Base32, Base85, Ascii85, hex, binary, decimal, octal, Morse code, URL encoding,
HTML entities, ROT13 and reversed text, in any combination. Use `-f` to read from a file and `-o` to
save the result.

### Other commands

| Command | What it does |
|---|---|
| `yam doctor` | Shows missing tools and how to install them |
| `yam cheat [type]` | Shows a cheatsheet, such as `yam cheat pcap` |
| `yam bust <url>` | Finds hidden directories with gobuster |

## Develop

yam has no Python dependencies. Run it with `bin/yam`, and test it with:

```bash
python3 -m unittest discover tests
```

To teach yam something new, add a decoder to `ENCODINGS` in `src/yam_ctf/decode.py`, or a function
marked `@check` in `src/yam_ctf/engine.py`.

## Disclaimer

yam is for education, CTFs and forensics in controlled environments. Check that your competition
allows automated tools, and only scan sites you have permission to test. Open unknown files in a VM.
