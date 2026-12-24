#!/usr/bin/env bash
# Installs yam for the current user, or updates it. No sudo needed.
set -euo pipefail

REPO_URL="${YAM_REPO:-https://github.com/yam0822/yam.git}"
BRANCH="${YAM_BRANCH:-main}"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/yam"
BIN_DIR="$HOME/.local/bin"
LAUNCHER="$BIN_DIR/yam"

fail() { echo "[x] $*" >&2; exit 1; }
trap 'echo "[x] yam was not installed or updated." >&2' ERR

command -v git >/dev/null || fail "git is required: sudo apt install git"
command -v python3 >/dev/null || fail "Python 3 is required: sudo apt install python3"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' \
  || fail "Python 3.9 or newer is required (found $(python3 --version))"

if [ -d "$APP_DIR/.git" ]; then
  echo "[+] Updating yam..."
  git -C "$APP_DIR" fetch --quiet "$REPO_URL" "$BRANCH"
  git -C "$APP_DIR" merge --quiet --ff-only FETCH_HEAD
elif [ -e "$APP_DIR" ]; then
  fail "$APP_DIR already exists but was not made by this installer. Move it and try again."
else
  echo "[+] Installing yam..."
  mkdir -p "$(dirname "$APP_DIR")"
  git clone --quiet --branch "$BRANCH" "$REPO_URL" "$APP_DIR"
fi

# -I stops Python importing modules from the current folder, which may hold
# untrusted challenge files.
mkdir -p "$BIN_DIR"
printf '#!/bin/sh\nexec python3 -I %q "$@"\n' "$APP_DIR/bin/yam" > "$LAUNCHER"
chmod +x "$LAUNCHER"

VERSION="$("$LAUNCHER" --version)"
echo "[+] $VERSION is ready."

# Version 1 lived in /usr/local/bin and would hide this one.
OLD=/usr/local/bin/yam
if [ -f "$OLD" ] && grep -q "yam - full colorized" "$OLD"; then
  echo "[!] The old version is still installed. Remove it with: sudo rm $OLD"
fi
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "[!] $BIN_DIR is not on your PATH. Add this line to ~/.zshrc or ~/.bashrc:"
     echo "    export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
