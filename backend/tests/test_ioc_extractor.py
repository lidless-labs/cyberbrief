"""Regression tests for clean and defanged IOC extraction."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError

import report.ioc_extractor as extractor
from report.ioc_extractor import DOMAIN_RE, extract_iocs


def values(text: str, kind: str) -> set[str]:
    return {ioc.value for ioc in extract_iocs(text) if ioc.type.value == kind}


def test_defanged_urls_and_addresses_are_refanged():
    found = extract_iocs("hxxps://evil[.]example.com/a and 192.0.2[.]4")
    assert {ioc.value for ioc in found} >= {"https://evil.example.com/a", "192.0.2.4"}
    assert all(ioc.defanged is True for ioc in found if ioc.value in {"https://evil.example.com/a", "192.0.2.4"})


def test_all_supported_defang_spellings():
    text = "HXXP://a[.]example.com HXXPS[://]b(dot)example.org FXP[:]//c[dot]example.net HXXP://d(.)example.com user[at]mail[.]example.com"
    found = extract_iocs(text)
    normalized = {ioc.value for ioc in found}
    assert "http://a.example.com" in normalized
    assert "https://b.example.org" in normalized
    assert "ftp://c.example.net" in normalized
    assert "http://d.example.com" in normalized
    assert {"http://a.example.com", "https://b.example.org", "ftp://c.example.net", "http://d.example.com"} <= values(text, "url")
    assert "mail.example.com" not in values(text, "domain")


def test_generic_tlds_and_file_suffix_denial():
    found = values("c2.bad-site.example.com payload.example.org mail.example.net file[.]txt app[.]js", "domain")
    assert {"c2.bad-site.example.com", "payload.example.org", "mail.example.net"} <= found
    assert not ({"file.txt", "app.js"} & found)
    assert DOMAIN_RE.fullmatch("node.example.abcdefghijklmnopqrstuvwx")


def test_email_domain_is_not_reported_as_domain():
    found = extract_iocs("contact user[@]example[.]com")
    assert not any(ioc.type.value == "domain" for ioc in found)


def test_clean_and_defanged_duplicate_is_one_and_marked():
    found = extract_iocs("bad.example.com and bad[.]example.com")
    matches = [ioc for ioc in found if ioc.value == "bad.example.com"]
    assert len(matches) == 1
    assert matches[0].defanged is True


def test_hash_precedence_prefers_longest_hashes():
    sha256 = "a" * 64
    sha1 = "b" * 40
    md5 = "c" * 32
    found = extract_iocs(f"{sha256} {sha1} {md5}")
    assert {ioc.type.value for ioc in found} == {"sha256", "sha1", "md5"}
    assert values(sha256, "sha1") == set()
    assert values(sha256, "md5") == set()


def test_cve_exclusions_and_ipv6(monkeypatch):
    monkeypatch.setattr(extractor, "EXCLUDED_IPS", {"192.0.2.1", "198.51.100.1"})
    found = extract_iocs("CVE-9999-12345 192.0.2.1 198.51.100.1 example.com 2001:db8::1")
    assert "CVE-9999-12345" in values("CVE-9999-12345", "cve")
    assert not ({"192.0.2.1", "198.51.100.1"} & values("192.0.2.1 198.51.100.1", "ipv4"))
    assert "example.com" not in values("example.com", "domain")
    assert "2001:db8::1" in values("2001:db8::1", "ipv6")


def test_long_adversarial_text_finishes_promptly():
    hostile = ("a" * 200_000) + "!" * 200_000 + "file[.]txt " * 10_000
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(extract_iocs, hostile)
        try:
            assert result.result(timeout=2) == []
        except TimeoutError:
            raise AssertionError("IOC extraction exceeded the 2 second bound")
