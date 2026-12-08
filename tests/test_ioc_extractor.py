"""
Tests for ioc_extractor.py
Run:  python -m unittest test_ioc_extractor -v
No network is used. reference_year is fixed so results never change over time.
"""

import base64
import hashlib
import os
import unittest

from ctiwatch.ioc_extractor import IOCExtractor, process_record, refang

EX = IOCExtractor(reference_year=2026)


def find(result, ioc_type, value=None):
    return [i for i in result["iocs"]
            if i["type"] == ioc_type and (value is None or i["value"] == value)]


def reasons(result):
    return [r["reason"] for r in result["rejected"]]


def make_v3_onion():
    """Build a syntactically valid v3 onion address (valid checksum)."""
    pubkey = bytes(range(32))
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return base64.b32encode(pubkey + checksum + version).decode().lower()


class DefangTests(unittest.TestCase):
    def test_defanged_url(self):
        r = EX.extract("payload at hxxp://example[.]com/login now")
        u = find(r, "url")[0]
        self.assertEqual(u["value"], "http://example.com/login")
        self.assertEqual(u["original"], "hxxp://example[.]com/login")
        self.assertTrue(u["defanged"])
        self.assertEqual(u["details"]["hostname"], "example.com")

    def test_defanged_https_url(self):
        r = EX.extract("hxxps://malware[.]example")
        self.assertEqual(find(r, "url")[0]["value"], "https://malware.example")

    def test_defanged_domain(self):
        r = EX.extract("c2 is example[.]com")
        d = find(r, "domain", "example.com")[0]
        self.assertEqual(d["original"], "example[.]com")
        self.assertTrue(d["defanged"])

    def test_defanged_email(self):
        r = EX.extract("contact admin[@]example[.]com")
        e = find(r, "email")[0]
        self.assertEqual(e["value"], "admin@example.com")
        self.assertEqual(e["original"], "admin[@]example[.]com")

    def test_defanged_ip(self):
        r = EX.extract("server 192[.]0[.]2[.]10")
        ip = find(r, "ipv4")[0]
        self.assertEqual(ip["value"], "192.0.2.10")
        self.assertEqual(ip["original"], "192[.]0[.]2[.]10")
        self.assertTrue(ip["defanged"])

    def test_refang_is_deterministic(self):
        t = "hxxp[:]//a[.]b[.]com and x[at]y[.]org"
        self.assertEqual(refang(t)[0], refang(t)[0])

    def test_normal_text_not_marked_defanged(self):
        r = EX.extract("visit https://example.com/a")
        self.assertFalse(find(r, "url")[0]["defanged"])


class IPTests(unittest.TestCase):
    def test_public_ip_is_global(self):
        ip = find(EX.extract("scan from 8.8.8.8"), "ipv4")[0]
        self.assertEqual(ip["details"]["scope"], "global")
        self.assertEqual(ip["flags"], [])

    def test_private_ip_kept_and_flagged_not_malicious(self):
        ip = find(EX.extract("internal host 10.0.0.5 was used"), "ipv4")[0]
        self.assertEqual(ip["details"]["scope"], "private")
        self.assertIn("non_public_ip", ip["flags"])
        self.assertNotIn("malicious", str(ip).lower())

    def test_loopback_and_link_local(self):
        r = EX.extract("127.0.0.1 and 169.254.1.1")
        self.assertEqual(find(r, "ipv4", "127.0.0.1")[0]["details"]["scope"], "loopback")
        self.assertEqual(find(r, "ipv4", "169.254.1.1")[0]["details"]["scope"], "link_local")

    def test_invalid_ipv4_is_rejected_not_dropped(self):
        r = EX.extract("bad ip 999.1.1.1 here")
        self.assertEqual(find(r, "ipv4"), [])
        self.assertIn("invalid_ipv4", reasons(r))

    def test_ip_with_port(self):
        ip = find(EX.extract("connect to 8.8.4.4:8080"), "ipv4")[0]
        self.assertEqual(ip["value"], "8.8.4.4")
        self.assertEqual(ip["details"]["port"], 8080)

    def test_ipv6(self):
        r = EX.extract("v6 2001:db8::1 seen")
        self.assertEqual(find(r, "ipv6")[0]["value"], "2001:db8::1")

    def test_invalid_ipv6_rejected(self):
        r = EX.extract("v6 2001:db8:::1 seen")
        self.assertEqual(find(r, "ipv6"), [])
        self.assertIn("invalid_ipv6", reasons(r))

    def test_time_and_mac_are_not_ips(self):
        r = EX.extract("at 12:30:45 mac aa:bb:cc:dd:ee:ff")
        self.assertEqual(find(r, "ipv6"), [])


class DomainTests(unittest.TestCase):
    def test_domain_case_and_trailing_dot(self):
        r = EX.extract("go to EVIL.Example.COM.")
        d = find(r, "domain")[0]
        self.assertEqual(d["value"], "evil.example.com")
        self.assertTrue(d["details"]["had_trailing_dot"])

    def test_syntactic_not_verified(self):
        d = find(EX.extract("paypal-login.com"), "domain")[0]
        self.assertFalse(d["validation"]["verified"])
        self.assertFalse(d["details"]["dns_checked"])

    def test_filename_is_rejected_with_reason(self):
        r = EX.extract("download leak_2019.txt and dump.sql")
        self.assertEqual(find(r, "domain"), [])
        self.assertIn("looks_like_filename", reasons(r))

    def test_ambiguous_extension_kept_low_confidence(self):
        d = find(EX.extract("grab payload.zip"), "domain")[0]
        self.assertEqual(d["confidence"], "low")
        self.assertIn("tld_is_also_file_extension", d["flags"])

    def test_unknown_tld_low_confidence(self):
        d = find(EX.extract("great.Thanks"), "domain")[0]
        self.assertEqual(d["confidence"], "low")

    def test_known_tld_medium(self):
        d = find(EX.extract("evil.ru"), "domain")[0]
        self.assertEqual(d["confidence"], "medium")


class UrlTests(unittest.TestCase):
    def test_url_hostname_extracted_separately(self):
        u = find(EX.extract("see https://Sub.Example.com:8443/a/b?x=1"), "url")[0]
        self.assertEqual(u["details"]["hostname"], "sub.example.com")
        self.assertEqual(u["details"]["port"], 8443)
        self.assertEqual(u["details"]["path"], "/a/b")

    def test_url_inside_brackets_and_punctuation(self):
        r = EX.extract("(see https://example.com/page), and [http://example.org/x].")
        values = {i["value"] for i in find(r, "url")}
        self.assertEqual(values, {"https://example.com/page", "http://example.org/x"})

    def test_url_with_ip_host(self):
        u = find(EX.extract("http://8.8.8.8/payload"), "url")[0]
        self.assertEqual(u["details"]["host_kind"], "ip")

    def test_userinfo_flagged(self):
        u = find(EX.extract("http://google.com@evil.com/login"), "url")[0]
        self.assertIn("url_contains_userinfo", u["flags"])

    def test_url_host_not_double_counted_as_domain(self):
        r = EX.extract("http://example.com/a")
        self.assertEqual(find(r, "domain"), [])


class HashTests(unittest.TestCase):
    MD5 = "d41d8cd98f00b204e9800998ecf8427e"
    SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_all_three_types(self):
        r = EX.extract(f"md5 {self.MD5} sha1 {self.SHA1} sha256 {self.SHA256}")
        self.assertEqual(len(find(r, "md5")), 1)
        self.assertEqual(len(find(r, "sha1")), 1)
        self.assertEqual(len(find(r, "sha256")), 1)

    def test_context_raises_confidence(self):
        high = find(EX.extract(f"sample hash: {self.MD5}"), "md5")[0]
        low = find(EX.extract(f"id {self.MD5}"), "md5")[0]
        self.assertEqual(high["confidence"], "high")
        self.assertEqual(low["confidence"], "low")
        self.assertIn("could_be_token_or_id", low["flags"])

    def test_uppercase_hash_normalized(self):
        h = find(EX.extract("md5 " + self.MD5.upper()), "md5")[0]
        self.assertEqual(h["value"], self.MD5)

    def test_all_digits_rejected(self):
        r = EX.extract("order " + "1" * 31 + "2")
        self.assertEqual(find(r, "md5"), [])
        self.assertIn("all_digits_not_a_hash", reasons(r))

    def test_repeated_char_rejected(self):
        r = EX.extract("a" * 32)
        self.assertIn("repeated_character", reasons(r))

    def test_unsupported_length_recorded(self):
        r = EX.extract("abcdef0123456789" * 3)  # 48 hex chars
        self.assertIn("unsupported_hex_length", reasons(r))


class CveEmailTests(unittest.TestCase):
    def test_cve_normalized_uppercase(self):
        c = find(EX.extract("exploit for cve-2024-3094 released"), "cve")[0]
        self.assertEqual(c["value"], "CVE-2024-3094")
        self.assertFalse(c["validation"]["verified"])
        self.assertNotIn("description", c["details"])
        self.assertNotIn("severity", c["details"])

    def test_cve_in_brackets(self):
        self.assertEqual(len(find(EX.extract("[CVE-2025-12345]"), "cve")), 1)

    def test_cve_year_out_of_range(self):
        r = EX.extract("CVE-1850-1234")
        self.assertEqual(find(r, "cve"), [])
        self.assertIn("cve_year_out_of_range", reasons(r))

    def test_email_normalized_original_preserved(self):
        e = find(EX.extract("mail Admin@Example.COM please"), "email")[0]
        self.assertEqual(e["value"], "admin@example.com")
        self.assertEqual(e["original"], "Admin@Example.COM")

    def test_email_in_angle_brackets(self):
        self.assertEqual(find(EX.extract("<admin@example.com>"), "email")[0]["value"],
                         "admin@example.com")

    def test_email_domain_not_double_counted(self):
        self.assertEqual(find(EX.extract("admin@example.com"), "domain"), [])


class OnionTests(unittest.TestCase):
    def test_valid_v3_onion(self):
        addr = make_v3_onion() + ".onion"
        r = EX.extract(f"market at {addr} open")
        self.assertEqual(find(r, "onion_domain")[0]["details"]["onion_version"], 3)

    def test_onion_url(self):
        addr = make_v3_onion() + ".onion"
        r = EX.extract(f"http://{addr}/forum")
        self.assertEqual(len(find(r, "onion_url")), 1)

    def test_bad_onion_recorded_as_rejected(self):
        r = EX.extract("visit abc.onion")
        self.assertEqual(find(r, "onion_domain"), [])
        self.assertIn("invalid_onion_length", reasons(r))

    def test_v3_with_bad_checksum_rejected(self):
        bad = ("a" * 56) + ".onion"
        self.assertIn("invalid_onion_v3_checksum", reasons(EX.extract(bad)))


class GeneralBehaviourTests(unittest.TestCase):
    def test_multiple_iocs_one_message(self):
        r = EX.extract("CVE-2024-3094 from 8.8.8.8 via evil.ru, mail a@evil.ru")
        types = {i["type"] for i in r["iocs"]}
        self.assertTrue({"cve", "ipv4", "domain", "email"} <= types)

    def test_same_indicator_only_once(self):
        r = EX.extract("8.8.8.8 then 8.8.8.8 and 8.8.8.8")
        ips = find(r, "ipv4")
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0]["occurrences"], 3)

    def test_snippet_preserved(self):
        ip = find(EX.extract("The attacker logged in from 8.8.8.8 yesterday."), "ipv4")[0]
        self.assertIn("attacker logged in from", ip["snippet"])

    def test_offsets_point_into_original_text(self):
        text = "x hxxp://example[.]com y"
        u = find(EX.extract(text), "url")[0]
        self.assertEqual(text[u["start"]:u["end"]], u["original"])

    def test_record_metadata_and_original_preserved(self):
        rec = {"source": "telegram", "channel": "chan", "message_id": 7,
               "collected_at": "2026-10-14", "message_raw": "see 8.8.8.8",
               "message_clean": "see", "language": "en"}
        out = process_record(rec, EX)
        for key, val in rec.items():
            self.assertEqual(out[key], val)
        self.assertEqual(out["ioc_summary"], {"ipv4": 1})

    def test_empty_and_none(self):
        self.assertEqual(EX.extract("")["iocs"], [])
        self.assertEqual(EX.extract(None)["iocs"], [])

    def test_extraction_never_uses_the_network(self):
        import socket
        original = socket.socket

        def blocked(*a, **k):
            raise AssertionError("network used during extraction")

        socket.socket = blocked
        try:
            EX.extract("http://example.com 8.8.8.8 evil.ru")
        finally:
            socket.socket = original


if __name__ == "__main__":
    unittest.main()
