"""Regression tests for clean and defanged IOC extraction."""

import signal
import time

import report.ioc_extractor as extractor
from models import IOC, IOCType
from report.generator import _merge_iocs
from report.ioc_extractor import extract_iocs, refang


def iocs(text: str, kind: str) -> list[IOC]:
    return [ioc for ioc in extract_iocs(text) if ioc.type == IOCType(kind)]


def test_defanged_url_and_ipv4_are_refanged():
    found = extract_iocs("hxxps://evil[.]example.com/a and 192.0.2[.]4")
    assert {ioc.value for ioc in found} >= {"https://evil.example.com/a", "192.0.2.4"}
    assert all(ioc.defanged is True for ioc in found if ioc.value in {"https://evil.example.com/a", "192.0.2.4"})


def test_each_supported_defang_style():
    text = (
        "HXXP://a[.]example.com HXXPS[://]b(dot)example.org "
        "FXP[:]//c[dot]example.net HXXP://d(.)example.com "
        "hxxps[:]//e.example.net user[at]mail[.]example.com"
    )
    found = extract_iocs(text)
    url_values = {ioc.value for ioc in found if ioc.type == IOCType.URL}
    assert {
        "http://a.example.com", "https://b.example.org", "ftp://c.example.net",
        "http://d.example.com", "https://e.example.net",
    } <= url_values
    assert all(ioc.defanged for ioc in found if ioc.type == IOCType.URL)


def test_generic_and_idn_tlds_are_checked_against_iana_list():
    text = "c2.bad-site.su payload.example.cloud mail.example.live node.example.xn--p1ai example.onion"
    assert {ioc.value for ioc in iocs(text, "domain")} == {
        "c2.bad-site.su", "payload.example.cloud", "mail.example.live", "node.example.xn--p1ai", "example.onion"
    }


def test_extension_like_real_tlds_use_filename_context():
    suffixes = ("zip", "sh", "md", "py", "so")
    filenames = " ".join(f"helper.{suffix}" for suffix in suffixes)
    domains = " ".join(f"c2.evil.{suffix}" for suffix in suffixes)
    found = extract_iocs(f"{filenames} {domains} src/c2.path.py import c2.module.py")
    domain_values = {ioc.value for ioc in found if ioc.type == IOCType.DOMAIN}
    assert domain_values == {f"c2.evil.{suffix}" for suffix in suffixes}


def test_file_suffixes_and_dotted_identifiers_are_not_domains():
    text = (
        "os.path.join obj.items django.db.models report.pdf config.yaml archive.tar.gz "
        "sheet.xlsx data.csv readme.docx page.html script.php bundle.zip image.bin data.dat "
        "settings.cfg server.log script.ps1 module.so data.xml app.yml file[.]txt app.js "
        "readme.md data.json helper.py script.sh binary.exe library.dll"
    )
    assert iocs(text, "domain") == []


def test_clean_and_defanged_emails_emit_email_without_domain_iocs():
    clean = extract_iocs("contact user@mail.example.com")
    assert [(ioc.type, ioc.value) for ioc in clean if ioc.type == IOCType.EMAIL] == [
        (IOCType.EMAIL, "user@mail.example.com")
    ]
    assert not any(ioc.type == IOCType.DOMAIN for ioc in clean)

    sentence_end = extract_iocs("contact user@mail.example.com.")
    email_at_end = next(ioc for ioc in sentence_end if ioc.type == IOCType.EMAIL)
    assert email_at_end.value == "user@mail.example.com"

    defanged = extract_iocs("contact u[at]mail[.]example[.]com")
    email = next(ioc for ioc in defanged if ioc.type == IOCType.EMAIL)
    assert email.value == "u@mail.example.com"
    assert email.defanged is True
    assert not any(ioc.type == IOCType.DOMAIN for ioc in defanged)

    at_brackets = extract_iocs("contact u[@]mail[.]example.com")
    bracket_email = next(ioc for ioc in at_brackets if ioc.type == IOCType.EMAIL)
    assert bracket_email.value == "u@mail.example.com"
    assert bracket_email.defanged is True
    assert not any(ioc.type == IOCType.DOMAIN for ioc in at_brackets)


def test_at_parentheses_are_only_refanged_for_a_valid_email():
    normalized, _, _ = refang("u(at)mail[.]example.com and words (at) here")
    assert "u@mail.example.com" in normalized
    assert "words (at) here" in normalized
    assert [(ioc.value, ioc.defanged) for ioc in iocs("u(at)mail[.]example.com", "email")] == [
        ("u@mail.example.com", True)
    ]


def test_clean_defanged_duplicates_merge_marker_and_clean_json_omits_it():
    found = extract_iocs("bad.example.com and bad[.]example.com")
    matches = [ioc for ioc in found if ioc.value == "bad.example.com"]
    assert len(matches) == 1
    assert matches[0].defanged is True
    assert "defanged" not in IOC(type=IOCType.DOMAIN, value="node.example.com").model_dump()
    assert IOC(type=IOCType.DOMAIN, value="node.example.com", defanged=True).model_dump()["defanged"] is True
    merged = _merge_iocs([
        IOC(type=IOCType.DOMAIN, value="host.example.com"),
        IOC(type=IOCType.DOMAIN, value="host.example.com"),
    ])
    assert len(merged) == 1 and merged[0].defanged is None
    assert "defanged" not in merged[0].model_dump()
    merged = _merge_iocs([
        IOC(type=IOCType.DOMAIN, value="host.example.com"),
        IOC(type=IOCType.DOMAIN, value="host.example.com", defanged=True),
    ])
    assert len(merged) == 1 and merged[0].defanged is True


def test_hash_precedence_uses_spans_and_keeps_standalone_md5():
    sha256 = "a" * 64
    sha1 = "b" * 40
    md5 = "c" * 32
    found = extract_iocs(f"{sha256} {sha1} {md5}")
    assert {ioc.type for ioc in found} == {IOCType.SHA256, IOCType.SHA1, IOCType.MD5}
    overlapping_sha1 = "a" * 40
    standalone_md5 = "a" * 32
    overlaps = extract_iocs(f"{overlapping_sha1} {standalone_md5}")
    assert [(ioc.type, ioc.value) for ioc in overlaps if ioc.type == IOCType.MD5] == [
        (IOCType.MD5, standalone_md5)
    ]


def test_cve_excluded_ips_domains_and_ipv6(monkeypatch):
    monkeypatch.setattr(extractor, "EXCLUDED_IPS", {"192.0.2.1", "198.51.100.1"})
    assert iocs("CVE-9999-12345", "cve")[0].value == "CVE-9999-12345"
    assert iocs("192.0.2.1 198.51.100.1", "ipv4") == []
    assert iocs("example.com", "domain") == []
    assert iocs("2001:db8::1", "ipv6")[0].value == "2001:db8::1"


def test_ipv6_candidate_boundaries_and_mapped_addresses():
    false_candidates = extract_iocs("std::vector a[::2] prefix::/64 x::y ::")
    assert not any(ioc.type == IOCType.IPV6 for ioc in false_candidates)

    mapped = extract_iocs("::ffff:192.0.2.4")
    assert [(ioc.type, ioc.value) for ioc in mapped if ioc.type in {IOCType.IPV4, IOCType.IPV6}] == [
        (IOCType.IPV6, "::ffff:192.0.2.4")
    ]
    bracketed = iocs("[2001:db8::2]", "ipv6")
    assert [ioc.value for ioc in bracketed] == ["2001:db8::2"]


def test_context_offset_mapping_preserves_full_defanged_indicator():
    found = extract_iocs("Earlier sentence. hxxps://evil[.]example.com/a. Next sentence.")
    url = next(ioc for ioc in found if ioc.type == IOCType.URL)
    assert url.context and "hxxps://evil[.]example.com/a" in url.context
    assert "Earlier sentence" not in url.context


def test_long_defanged_url_remains_whole_with_long_surrounding_text():
    original_url = "hxxps://c2[.]evil[.]example.zip/" + "a" * 240
    text = "leading " + "context " * 40 + original_url + " trailing " + "context " * 40
    url = next(ioc for ioc in extract_iocs(text) if ioc.type == IOCType.URL)
    assert url.context and original_url in url.context


def test_refang_scheme_tokens_only_in_scheme_position():
    normalized, _, _ = refang("hxxp.example.com HXXP://node.example.com")
    assert normalized == "hxxp.example.com http://node.example.com"
    found = extract_iocs("hxxp.example.com")
    assert any(ioc.type == IOCType.DOMAIN and ioc.value == "hxxp.example.com" for ioc in found)
    assert not any(ioc.type == IOCType.URL for ioc in found)


def test_url_host_matching_and_dedup_are_case_insensitive():
    found = extract_iocs("HTTP://C2.ExAmPlE.Com/a c2.example.com and http://c2.example.com/a")
    urls = [ioc for ioc in found if ioc.type == IOCType.URL]
    assert [ioc.value for ioc in urls] == ["http://c2.example.com/a"]
    assert not any(ioc.type == IOCType.DOMAIN for ioc in found)


def test_malformed_urls_are_skipped_without_crashing():
    for value in (
        "http://[::1",
        "http://evil.example.com:bad/",
        "http://evil.example.com:99999/",
    ):
        found = extract_iocs(value)
        assert not any(ioc.type == IOCType.URL for ioc in found), value


def test_dot_chain_and_refanged_dot_chain_scan_under_one_second():
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(AssertionError("scanner exceeded one second")))
    inputs = ["a." * 50_000 + "com", "a[.]" * 20_000 + "com"]
    timings = []
    for hostile in inputs:
        started = time.perf_counter()
        signal.setitimer(signal.ITIMER_REAL, 1.0)
        try:
            assert extract_iocs(hostile) == []
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        elapsed = time.perf_counter() - started
        timings.append(elapsed)
        assert elapsed < 0.8, f"100 KB adversarial input took {elapsed:.3f}s"
    print(f"adversarial input timings: clean={timings[0]:.4f}s refanged={timings[1]:.4f}s")


def test_mixed_ipv4_ipv6_spans_are_suppressed_in_linear_time():
    text = "192.0.2.1 2001:db8::1 " * 4096 + "x" * 12_288
    assert len(text.encode("ascii")) == 100 * 1024
    started = time.perf_counter()
    signal.setitimer(signal.ITIMER_REAL, 1.0)
    try:
        found = extract_iocs(text)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    elapsed = time.perf_counter() - started
    assert elapsed < 0.8, f"100 KiB mixed address input took {elapsed:.3f}s"
    assert len([ioc for ioc in found if ioc.type == IOCType.IPV4]) == 1
    assert len([ioc for ioc in found if ioc.type == IOCType.IPV6]) == 1
    print(f"mixed IPv4/IPv6 input timing: {elapsed:.4f}s")
