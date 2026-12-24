"""Read-only recon for a web challenge.

`yam web <url>` fetches the one URL you give it and a few well-known paths on
the same host (robots.txt, a couple of common config leaks), reads what comes
back, and points out what a beginner should check next: comments, cookies,
headers, an exposed .git, a weak JWT. It only ever sends GET requests, only to
the host you named, and it never submits a form, logs in or changes anything.
Only run it against a site you are allowed to test.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, NamedTuple, Optional, Tuple

from .flags import FlagFinder

TIMEOUT = 10
MAX_BODY = 3_000_000
MAX_SCRIPTS = 12
USER_AGENT = "yam/2 (CTF recon; https://github.com/yam0822/yam)"

# A short, safe list: files that are only a problem because they got published.
PROBES = ["robots.txt", "sitemap.xml", ".git/HEAD", ".env", "security.txt",
          ".well-known/security.txt", "flag.txt", "backup.zip"]


class Page(NamedTuple):
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes


class Finding(NamedTuple):
    where: str
    note: str


def fetch(url: str) -> Optional[Page]:
    """One GET request. Returns None if it could not be reached."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BODY)
            headers = {k.lower(): v for k, v in response.headers.items()}
            return Page(response.geturl(), response.status, headers, body)
    except urllib.error.HTTPError as error:
        return Page(url, error.code, {k.lower(): v for k, v in error.headers.items()},
                    error.read(MAX_BODY) if error.fp else b"")
    except (urllib.error.URLError, ValueError, OSError):
        return None


# ---- What to look at ----

def check_headers(page: Page) -> List[Finding]:
    out = []
    server = page.headers.get("server")
    if server:
        out.append(Finding("Server header", server))
    powered = page.headers.get("x-powered-by")
    if powered:
        out.append(Finding("X-Powered-By", powered))
    for name, value in page.headers.items():
        if name.startswith("x-") and name not in ("x-powered-by", "x-frame-options",
                                                   "x-content-type-options", "x-xss-protection"):
            out.append(Finding(f"Custom header {name}", value))
    for cookie in page.headers.get("set-cookie", "").split("\n"):
        if cookie:
            flags = [f for f in ("HttpOnly", "Secure") if f.lower() not in cookie.lower()]
            missing = f" (no {', '.join(flags)})" if flags else ""
            out.append(Finding("Cookie", cookie.split(";")[0] + missing))
            out += _jwt_findings(cookie)
    return out


def check_body(page: Page) -> List[Finding]:
    text = page.body.decode("utf-8", "replace")
    out = []
    for comment in re.findall(r"<!--(.*?)-->", text, re.S)[:20]:
        if comment.strip():
            out.append(Finding("HTML comment", " ".join(comment.split())[:200]))
    for todo in re.findall(r"(?i)(?://|#|/\*)\s*(TODO|FIXME|HACK|XXX|password|secret|key)\b[^\n\r*]*",
                           text)[:20]:
        out.append(Finding("Code comment", todo.strip()[:200]))
    for match in re.findall(r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*"
                            r"[\"']([^\"'\s]{4,})[\"']", text)[:20]:
        out.append(Finding("Possible secret in the page", f"{match[0]} = {match[1]}"))
    for script in re.findall(r'src=[\"\']([^\"\']+\.js[^\"\']*)', text)[:30]:
        out.append(Finding("Script", script))
    return out


def _jwt_findings(text: str) -> List[Finding]:
    out = []
    for token in re.findall(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", text):
        try:
            header = json.loads(_b64url(token.split(".")[0]))
            payload = json.loads(_b64url(token.split(".")[1]))
        except (ValueError, IndexError):
            continue
        out.append(Finding("JWT payload", json.dumps(payload)[:200]))
        if str(header.get("alg", "")).lower() == "none":
            out.append(Finding("JWT", "alg is 'none' — the signature is not checked."))
    return out


def _b64url(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def git_pack(page: Page) -> Optional[Finding]:
    if page.status == 200 and page.body.startswith(b"ref:"):
        return Finding("Exposed .git", "The .git folder is downloadable. Recover the source with "
                       "git-dumper, then read its history for the flag.")
    return None


# ---- Driver ----

def recon(url: str, finder: FlagFinder) -> Tuple[List[Finding], List[Tuple[str, bytes]], List]:
    """Returns findings, (label, bytes) blobs for flag scanning, and a list of notes."""
    if "://" not in url:
        url = "http://" + url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return [], [], ["That does not look like an http(s) URL."]
    root = f"{parts.scheme}://{parts.netloc}"

    findings: List[Finding] = []
    blobs: List[Tuple[str, bytes]] = []
    notes: List[str] = []

    main = fetch(url)
    if not main:
        return [], [], [f"Could not reach {url}."]
    notes.append(f"{url} -> {main.status}")
    findings += check_headers(main) + check_body(main)
    blobs.append((url, main.body))

    scripts = [f.note for f in findings if f.where == "Script"]
    for src in dict.fromkeys(scripts[:MAX_SCRIPTS]):
        target = urllib.parse.urljoin(url, src)
        if urllib.parse.urlsplit(target).netloc != parts.netloc:
            continue  # only same-host scripts
        page = fetch(target)
        if page and page.status == 200 and page.body.strip():
            blobs.append((src, page.body))
            findings += [f for f in check_body(page) if f.where != "Script"]

    for probe in PROBES:
        page = fetch(f"{root}/{probe}")
        if page and page.status == 200 and page.body.strip():
            notes.append(f"/{probe} exists ({len(page.body)} bytes)")
            blobs.append((f"/{probe}", page.body))
            leak = git_pack(page) if probe == ".git/HEAD" else None
            findings.append(leak or Finding(f"/{probe}", "present — worth reading"))
            if probe not in (".git/HEAD",):
                findings += check_headers(page)
    return findings, blobs, notes
