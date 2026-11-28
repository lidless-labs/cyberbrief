"""IOC (Indicator of Compromise) extraction from text using regex patterns."""

from __future__ import annotations

import re
import logging
import ipaddress
from typing import Optional

from models import IOC, IOCType

logger = logging.getLogger(__name__)

# ─── Regex Patterns ───────────────────────────────────────────────────────────

# IPv4: dotted quad with octet validation
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)

# IPv6: simplified but covers common formats
IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
)

# URLs: common web and file transfer schemes, including defanged forms after refang.
URL_RE = re.compile(
    r"(?:https?|ftp)://[^\s<>\"')\]},;]{1,2048}",
    re.IGNORECASE,
)

# Domains: basic domain pattern (exclude common false positives)
DOMAIN_RE = re.compile(
    r"(?<![a-zA-Z0-9_@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9-])",
    re.IGNORECASE,
)

FILE_SUFFIXES = {"js", "py", "sh", "md", "json", "exe", "dll", "txt"}


def refang(text: str) -> tuple[str, list[int], list[bool]]:
    """Return normalized indicator text and a mapping back to original offsets."""
    # Each pass is a bounded literal-token substitution. No input-dependent nested
    # repetition is used, so hostile long strings cannot trigger regex blowups.
    tokens = (
        (re.compile(r"hxxps", re.IGNORECASE), "https"),
        (re.compile(r"hxxp", re.IGNORECASE), "http"),
        (re.compile(r"fxp", re.IGNORECASE), "ftp"),
        (re.compile(r"\[://\]", re.IGNORECASE), "://"),
        (re.compile(r"\[:\]"), ":"),
        (re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.IGNORECASE), "."),
        (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    )
    chars = list(text)
    offsets = list(range(len(text)))
    changed = [False] * len(text)
    for pattern, replacement in tokens:
        source = "".join(chars)
        out_chars: list[str] = []
        out_offsets: list[int] = []
        out_changed: list[bool] = []
        cursor = 0
        for match in pattern.finditer(source):
            out_chars.extend(chars[cursor:match.start()])
            out_offsets.extend(offsets[cursor:match.start()])
            out_changed.extend(changed[cursor:match.start()])
            origin = offsets[match.start()]
            out_chars.extend(replacement)
            out_offsets.extend([origin] * len(replacement))
            out_changed.extend([True] * len(replacement))
            cursor = match.end()
        out_chars.extend(chars[cursor:])
        out_offsets.extend(offsets[cursor:])
        out_changed.extend(changed[cursor:])
        chars, offsets, changed = out_chars, out_offsets, out_changed
    return "".join(chars), offsets, changed

# Hashes
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

# CVE IDs
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# Known false-positive domains to exclude
EXCLUDED_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "localhost.com",
    "schema.org",
    "w3.org",
    "google.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "apple.com",
    "mozilla.org",
}

# Known false-positive IPs
EXCLUDED_IPS = {
    "0.0.0.0",
    "127.0.0.1",
    "255.255.255.255",
    "1.1.1.1",
    "8.8.8.8",
    "8.8.4.4",
}


def _get_context(text: str, match_start: int, match_end: int, window: int = 100) -> str:
    """Extract surrounding context (sentence-level) for an IOC match."""
    # Look for sentence boundaries
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)

    # Try to find sentence boundaries
    snippet = text[start:end].strip()

    # Find first sentence start
    for char in (".", "!", "?", "\n"):
        idx = snippet.find(char)
        if idx != -1 and idx < match_start - start:
            snippet = snippet[idx + 1 :].strip()
            break

    # Find last sentence end
    for char in (".", "!", "?", "\n"):
        idx = snippet.rfind(char)
        if idx != -1 and idx > 0:
            snippet = snippet[: idx + 1].strip()
            break

    return snippet[:200]  # Cap at 200 chars


def extract_iocs(text: str) -> list[IOC]:
    """
    Extract and deduplicate IOCs from text.

    Extracts:
    - IPv4 addresses (with octet validation)
    - IPv6 addresses
    - Domains
    - URLs
    - MD5, SHA1, SHA256 hashes
    - CVE identifiers

    Returns:
        Deduplicated list of IOC objects with context.
    """
    seen: set[tuple[str, str]] = set()
    iocs: list[IOC] = []
    normalized, offsets, changed = refang(text)

    def _add(ioc_type: IOCType, value: str, context: Optional[str] = None, is_defanged: bool = False) -> None:
        key = (ioc_type.value, value)
        if key not in seen:
            seen.add(key)
            iocs.append(
                IOC(type=ioc_type, value=value, context=context, sources=[], defanged=True if is_defanged else None)
            )
        elif is_defanged:
            for existing in iocs:
                if (existing.type.value, existing.value) == key:
                    existing.defanged = True
                    break

    def _context(match: re.Match[str]) -> tuple[str, bool]:
        start, end = match.start(), match.end()
        original_start = offsets[start] if start < len(offsets) else len(text)
        original_end = min(len(text), offsets[end - 1] + 1) if end else original_start
        was_defanged = any(changed[start:end])
        return _get_context(text, original_start, original_end), was_defanged

    # Extract SHA256 first (longest hash, to avoid partial matches)
    for m in SHA256_RE.finditer(normalized):
        value = m.group().lower()
        ctx, df = _context(m)
        _add(IOCType.SHA256, value, ctx, df)

    # SHA1 — skip if already captured as part of SHA256
    for m in SHA1_RE.finditer(normalized):
        value = m.group().lower()
        if not any(value in ioc.value for ioc in iocs if ioc.type == IOCType.SHA256):
            ctx, df = _context(m)
            _add(IOCType.SHA1, value, ctx, df)

    # MD5 — skip if already captured as part of longer hash
    for m in MD5_RE.finditer(normalized):
        value = m.group().lower()
        if not any(
            value in ioc.value
            for ioc in iocs
            if ioc.type in (IOCType.SHA256, IOCType.SHA1)
        ):
            ctx, df = _context(m)
            _add(IOCType.MD5, value, ctx, df)

    # CVE IDs
    for m in CVE_RE.finditer(normalized):
        value = m.group().upper()
        ctx, df = _context(m)
        _add(IOCType.CVE, value, ctx, df)

    # IPv4
    for m in IPV4_RE.finditer(normalized):
        value = m.group()
        if value not in EXCLUDED_IPS:
            ctx, df = _context(m)
            _add(IOCType.IPV4, value, ctx, df)

    # IPv6
    for m in IPV6_RE.finditer(normalized):
        value = m.group().lower()
        try:
            ipaddress.IPv6Address(value)
        except ipaddress.AddressValueError:
            continue
        ctx, df = _context(m)
        _add(IOCType.IPV6, value, ctx, df)

    # URLs
    for m in URL_RE.finditer(normalized):
        value = m.group().rstrip(".,;:)")
        ctx, df = _context(m)
        _add(IOCType.URL, value, ctx, df)

    # Domains (skip if part of already-extracted URL)
    extracted_urls = {ioc.value for ioc in iocs if ioc.type == IOCType.URL}
    for m in DOMAIN_RE.finditer(normalized):
        value = m.group().lower().rstrip(".")
        if value.rsplit(".", 1)[-1] not in FILE_SUFFIXES and value not in EXCLUDED_DOMAINS:
            # Check if this domain is part of an already-extracted URL
            in_url = any(value in url for url in extracted_urls)
            if not in_url:
                ctx, df = _context(m)
                _add(IOCType.DOMAIN, value, ctx, df)

    logger.info("Extracted %d IOCs from text (%d chars)", len(iocs), len(text))
    return iocs
