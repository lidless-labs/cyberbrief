"""IOC extraction from clean and defanged threat report text."""

from __future__ import annotations

import ipaddress
import logging
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from models import IOC, IOCType

logger = logging.getLogger(__name__)

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
# Capture the whole address-like run. ipaddress does the strict validation.
IPV6_RE = re.compile(r"(?<![0-9A-Za-z:])[0-9A-Fa-f:.]{2,}(?![0-9A-Za-z:])")
URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"')\]},;]{1,2048}", re.IGNORECASE)
DOMAIN_RUN_RE = re.compile(r"[A-Za-z0-9.-]+")
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}"
    r"@[A-Za-z0-9.-]{1,253}(?![A-Za-z0-9-])"
)
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

FILE_SUFFIXES = {
    "js", "py", "sh", "md", "json", "exe", "dll", "txt", "pdf", "docx",
    "xlsx", "csv", "yaml", "yml", "xml", "html", "php", "zip", "gz", "bin",
    "dat", "cfg", "log", "ps1", "so",
}
EXCLUDED_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost.com", "schema.org",
    "w3.org", "google.com", "github.com", "wikipedia.org", "microsoft.com",
    "apple.com", "mozilla.org",
}
EXCLUDED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "1.1.1.1", "8.8.8.8", "8.8.4.4"}
_TLD_FILE = Path(__file__).with_name("iana_tlds.txt")


def _load_tlds() -> frozenset[str]:
    return frozenset(
        line.strip().lower()
        for line in _TLD_FILE.read_text(encoding="ascii").splitlines()
        if line.strip() and not line.startswith("#")
    )


IANA_TLDS = _load_tlds() | {"onion"}


def _valid_domain(value: str) -> bool:
    if len(value) > 253:
        return False
    labels = value.lower().rstrip(".").split(".")
    if len(labels) < 2 or labels[-1] not in IANA_TLDS:
        return False
    return all(
        1 <= len(label) <= 63
        and label[0].isalnum()
        and label[-1].isalnum()
        and all(char.isalnum() or char == "-" for char in label)
        for label in labels
    )


def _looks_like_filename(value: str, text: str, start: int, end: int) -> bool:
    suffix = value.rsplit(".", 1)[-1]
    if suffix not in FILE_SUFFIXES:
        return False
    labels = value.split(".")
    if len(labels) == 2:
        return True
    if (start > 0 and text[start - 1] in "/\\") or (end < len(text) and text[end] in "/\\"):
        return True
    before = text[max(0, start - 80):start]
    after = text[end:min(len(text), end + 40)]
    if re.search(r"\b(?:import|from|require|include)\s+$", before, re.IGNORECASE):
        return True
    if re.match(r"\s+(?:import|from)\b", after, re.IGNORECASE):
        return True
    return False


def _refang_at_email(text: str, match: re.Match[str]) -> bool:
    left_text = text[max(0, match.start() - 65):match.start()]
    right_text = text[match.end():match.end() + 254]
    left = re.search(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$", left_text)
    right = re.match(r"[A-Za-z0-9.-]{1,253}", right_text)
    if not left or not right:
        return False
    domain = right.group().rstrip(".")
    return _valid_domain(domain) and (match.end() + len(right.group()) == len(text) or
            not (text[match.end() + len(right.group())].isalnum() or text[match.end() + len(right.group())] in ".-"))


def refang(text: str) -> tuple[str, list[int], list[bool]]:
    """Refang recognized tokens and retain a normalized-to-original offset map."""
    offsets = list(range(len(text)))
    changed = [False] * len(text)
    scheme_re = re.compile(r"(?<![A-Za-z0-9])(?:hxxps|hxxp|fxp)(?=[:\[])", re.IGNORECASE)
    for pattern, replacement in (
        (scheme_re, lambda m: {"hxxps": "https", "hxxp": "http", "fxp": "ftp"}[m.group().lower()]),
        (re.compile(r"\[://\]", re.IGNORECASE), lambda _m: "://"),
        (re.compile(r"\[:\]"), lambda _m: ":"),
        (re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.IGNORECASE), lambda _m: "."),
        (re.compile(r"\[@\]|\[at\]", re.IGNORECASE), lambda _m: "@"),
        (re.compile(r"\(at\)", re.IGNORECASE), lambda _m: "@",),
    ):
        # Replacement can vary by scheme token; keep all passes bounded and linear.
        replacement_fn = replacement if callable(replacement) else lambda _m, value=replacement: value
        out: list[str] = []
        out_offsets: list[int] = []
        out_changed: list[bool] = []
        cursor = 0
        for match in pattern.finditer(text):
            if pattern.pattern == r"\(at\)" and not _refang_at_email(text, match):
                continue
            out.append(text[cursor:match.start()])
            out_offsets.extend(offsets[cursor:match.start()])
            out_changed.extend(changed[cursor:match.start()])
            value = replacement_fn(match)
            out.append(value)
            out_offsets.extend([offsets[match.start()]] * len(value))
            out_changed.extend([True] * len(value))
            cursor = match.end()
        out.append(text[cursor:])
        out_offsets.extend(offsets[cursor:])
        out_changed.extend(changed[cursor:])
        text, offsets, changed = "".join(out), out_offsets, out_changed
    return text, offsets, changed


def _get_context(text: str, match_start: int, match_end: int, window: int = 100) -> str:
    """Return sentence context without treating bracketed defanging as punctuation."""
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)
    left = start
    for index in range(match_start - 1, start - 1, -1):
        char = text[index]
        if char in ".!?\n" and not (
            char == "." and ((index > 0 and text[index - 1] in "[]()") or
                              (index + 1 < len(text) and text[index + 1] in "[]()"))
        ):
            left = index + 1
            break
    right = end
    for index in range(match_end, end):
        char = text[index]
        if char in ".!?\n" and not (
            char == "." and ((index > 0 and text[index - 1] in "[]()") or
                              (index + 1 < len(text) and text[index + 1] in "[]()"))
        ):
            right = index + 1
            break
    while left < match_start and text[left].isspace():
        left += 1
    while right > match_end and text[right - 1].isspace():
        right -= 1
    match_size = match_end - match_start
    if right - left <= 200:
        return text[left:right]
    if match_size >= 200:
        return text[match_start:match_end]
    left_budget = min(50, 200 - match_size)
    right_budget = 200 - match_size - left_budget
    context_start = max(left, match_start - left_budget)
    context_end = min(right, match_end + right_budget)
    remaining = 200 - (context_end - context_start)
    if remaining and context_start > left:
        extra = min(remaining, context_start - left)
        context_start -= extra
        remaining -= extra
    if remaining and context_end < right:
        context_end += min(remaining, right - context_end)
    return text[context_start:context_end]


def _mapped_span(offsets: list[int], start: int, end: int, original_length: int) -> tuple[int, int]:
    if start >= end:
        return (min(start, original_length), min(start, original_length))
    original_end = offsets[end] if end < len(offsets) else original_length
    return offsets[start], min(original_length, original_end)


def _canonical_url(value: str) -> Optional[tuple[str, str]]:
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()
    if ":" in host:
        host = f"[{host}]"
    if port is not None:
        host = f"{host}:{port}"
    if parts.username is not None:
        auth = parts.username
        if parts.password is not None:
            auth += f":{parts.password}"
        host = f"{auth}@{host}"
    return urlunsplit((parts.scheme.lower(), host, parts.path, parts.query, parts.fragment)), parts.hostname.lower()


def extract_iocs(text: str) -> list[IOC]:
    by_key: dict[tuple[str, str], IOC] = {}
    iocs: list[IOC] = []
    normalized, offsets, changed = refang(text)

    def add(ioc_type: IOCType, value: str, match: re.Match[str], normalized_value: Optional[str] = None) -> None:
        key_value = normalized_value if normalized_value is not None else value
        key = (ioc_type.value, key_value)
        original_start, original_end = _mapped_span(offsets, match.start(), match.end(), len(text))
        was_defanged = any(changed[match.start():match.end()])
        existing = by_key.get(key)
        if existing is None:
            existing = IOC(type=ioc_type, value=value, context=_get_context(text, original_start, original_end),
                           sources=[], defanged=True if was_defanged else None)
            by_key[key] = existing
            iocs.append(existing)
        elif was_defanged:
            existing.defanged = True

    # Hash precedence is based on covered spans, not coincidental substring content.
    sha256_matches = list(SHA256_RE.finditer(normalized))
    sha256_spans = [(m.start(), m.end()) for m in sha256_matches]
    for match in sha256_matches:
        add(IOCType.SHA256, match.group().lower(), match)
    sha1_spans: list[tuple[int, int]] = []
    for match in SHA1_RE.finditer(normalized):
        if any(start <= match.start() and match.end() <= end for start, end in sha256_spans):
            continue
        sha1_spans.append((match.start(), match.end()))
        add(IOCType.SHA1, match.group().lower(), match)
    for match in MD5_RE.finditer(normalized):
        covered = sha256_spans + sha1_spans
        if any(start <= match.start() and match.end() <= end for start, end in covered):
            continue
        add(IOCType.MD5, match.group().lower(), match)

    for match in CVE_RE.finditer(normalized):
        add(IOCType.CVE, match.group().upper(), match)

    # Validate whole IPv6-like runs before IPv4 extraction so mapped IPv4 stays one IOC.
    ipv6_spans: list[tuple[int, int]] = []
    for match in IPV6_RE.finditer(normalized):
        bracketed = (
            match.start() > 0 and normalized[match.start() - 1] == "["
            and match.end() < len(normalized) and normalized[match.end()] == "]"
        )
        if bracketed:
            opening = match.start() - 1
            if opening > 0 and (normalized[opening - 1].isalnum() or normalized[opening - 1] == "_"):
                continue
        candidate = match.group()
        try:
            address = ipaddress.IPv6Address(candidate)
        except ipaddress.AddressValueError:
            # A sentence-ending full stop is outside the address candidate.
            candidate = candidate.rstrip(".")
            if not candidate or candidate == match.group():
                continue
            try:
                address = ipaddress.IPv6Address(candidate)
            except ipaddress.AddressValueError:
                continue
        mapped = address.ipv4_mapped
        if address.is_unspecified or address.is_loopback or (mapped and (mapped.is_unspecified or mapped.is_loopback)):
            continue
        ipv6_end = match.start() + len(candidate)
        ipv6_spans.append((match.start(), ipv6_end))
        ipv6_value = f"::ffff:{mapped}" if mapped else address.compressed.lower()
        add(IOCType.IPV6, ipv6_value, _span_match(normalized, match.start(), ipv6_end))

    ipv6_index = 0
    for match in IPV4_RE.finditer(normalized):
        while ipv6_index < len(ipv6_spans) and ipv6_spans[ipv6_index][1] <= match.start():
            ipv6_index += 1
        if (ipv6_index < len(ipv6_spans)
                and ipv6_spans[ipv6_index][0] <= match.start()
                and match.end() <= ipv6_spans[ipv6_index][1]):
            continue
        value = match.group()
        if value not in EXCLUDED_IPS:
            add(IOCType.IPV4, value, match)

    url_hosts: set[str] = set()
    for match in URL_RE.finditer(normalized):
        canonical = _canonical_url(match.group().rstrip(".,;:)"))
        if canonical is None:
            continue
        value, host = canonical
        url_hosts.add(host)
        add(IOCType.URL, value, match, value)

    email_spans: list[tuple[int, int]] = []
    for match in EMAIL_RE.finditer(normalized):
        email_value = match.group().rstrip(".")
        if not email_value:
            continue
        email_match = _span_match(normalized, match.start(), match.start() + len(email_value))
        value = email_value.lower()
        local, domain = value.rsplit("@", 1)
        if not _valid_domain(domain):
            continue
        email_spans.append((email_match.start(), email_match.end()))
        add(IOCType.EMAIL, f"{local}@{domain}", email_match)

    # Candidate scanning and Python label validation are linear in the input size.
    email_index = 0
    for run in DOMAIN_RUN_RE.finditer(normalized):
        raw = run.group()
        leading = len(raw) - len(raw.lstrip("."))
        candidate = raw.strip(".")
        if not candidate:
            continue
        value = candidate.lower()
        start = run.start() + leading
        end = start + len(candidate)
        suffix = value.rsplit(".", 1)[-1]
        if not _valid_domain(value) or value in EXCLUDED_DOMAINS:
            continue
        if _looks_like_filename(value, normalized, start, end):
            continue
        while email_index < len(email_spans) and email_spans[email_index][1] <= start:
            email_index += 1
        if email_index < len(email_spans) and email_spans[email_index][0] <= start and end <= email_spans[email_index][1]:
            continue
        if value in url_hosts:
            continue
        # Keep the actual normalized span for defang detection and context.
        add(IOCType.DOMAIN, value, _span_match(normalized, start, end))

    logger.info("Extracted %d IOCs from text (%d chars)", len(iocs), len(text))
    return iocs

def _span_match(text: str, start: int, end: int) -> re.Match[str]:
    """Create a real match object for an already-validated domain span."""
    return re.compile(re.escape(text[start:end])).match(text, start, end)  # type: ignore[return-value]
