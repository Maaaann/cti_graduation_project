"""
CTIWatch - IOC extractor (Step 5)

Reads cleaned_data.jsonl (it uses the ORIGINAL text in "message_raw"),
extracts indicators of compromise, and writes iocs_data.jsonl.

Design rules (from the project spec):
  * Regex only finds CANDIDATES. Every candidate is then validated.
  * Candidates that fail validation are NOT silently dropped: they are
    stored in "rejected_candidates" with a reason.
  * The extractor never opens URLs and never does DNS lookups.
  * Defanged indicators (hxxp, [.], [@] ...) are normalized, and the
    original defanged text is kept in the "original" field.
  * Valid is not the same as verified: every IOC carries
    validation = {"syntax_valid": True, "verified": False}.

Run:
    python ioc_extractor.py                 # process the whole file
    python ioc_extractor.py "some text"     # quick test on one string
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from datetime import date
from urllib.parse import urlparse

INPUT_FILE = "cleaned_data.jsonl"
OUTPUT_FILE = "iocs_data.jsonl"
SNIPPET_RADIUS = 60  # characters of context kept on each side of an IOC

# ---------------------------------------------------------------------------
# Known TLDs and file extensions (used only to reduce false positives)
# ---------------------------------------------------------------------------
_COUNTRY_TLDS = """
ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm
bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy
cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh
gi gl gm gn gp gq gr gt gu gw gy hk hn hr ht hu id ie il im in io iq ir is it
je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly
ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf
ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro
rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td
tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu
wf ws ye yt za zm zw
""".split()

_GENERIC_TLDS = """
com net org info biz edu gov mil int name pro mobi asia tel travel jobs museum
aero coop xyz top site online club shop store app dev cloud tech page blog link
live life world today news agency email network digital solutions services
support systems zone tools website space fun icu vip work buzz cyou monster
click download stream bid win loan review date trade party science racing
cricket faith accountant men cam rest bar xin ltd group company center zip mov
""".split()

COMMON_TLDS = set(_COUNTRY_TLDS) | set(_GENERIC_TLDS)

# Extensions that are never real TLDs: "leak_2019.txt" is a file, not a domain.
FILE_EXT_STRICT = {
    "txt", "csv", "json", "rar", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "exe", "dll",
    "htm", "html", "php", "sql", "log", "bin", "apk", "iso", "avi", "mkv",
    "bat", "tar", "gz", "tgz", "tmp", "bak", "cfg", "conf", "ini", "xml",
    "yaml", "yml", "jar", "msi", "dmg", "rtf", "lnk", "vbs", "docm", "xlsm",
    "pem", "db", "dat", "js", "jsp", "asp", "aspx", "java", "cpp", "class",
}
# Extensions that ARE real TLDs too (.zip, .py, .sh ...): keep, but low confidence.
FILE_EXT_AMBIGUOUS = {"zip", "mov", "py", "sh", "md", "pl", "rs", "so", "cc", "ps"}


def _load_tlds(path="tlds-alpha-by-domain.txt"):
    """Built-in TLD list, extended by the IANA file if you downloaded it."""
    tlds = set(COMMON_TLDS)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    tlds.add(line)
    return tlds


# ---------------------------------------------------------------------------
# 1. Defang normalization (deterministic, with offset map back to the original)
# ---------------------------------------------------------------------------
_DEFANG_RE = re.compile(
    r"(?P<scheme>\bh(?:xx|\*\*)p(?P<s>s?)(?=\[?:))"                       # hxxp / hxxps / h**p
    r"|(?P<colon>\[\s*:\s*(?://)?\s*\])"                                   # [:]  [://]
    r"|(?P<dot>(?<=\w)(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}"
    r"|\[dot\]|\(dot\)|\{dot\})(?=\w))"                                    # [.] (.) {.} [dot]
    r"|(?P<at>(?<=\w)(?:\[\s*@\s*\]|\(\s*@\s*\)|\{\s*@\s*\}"
    r"|\[at\]|\(at\)|\{at\})(?=\w))",                                      # [@] (@) [at]
    re.IGNORECASE,
)


def _replacement(m):
    if m.group("scheme") is not None:
        return "https" if m.group("s") else "http"
    if m.group("colon") is not None:
        return re.sub(r"[\[\]\s]", "", m.group("colon"))
    if m.group("dot") is not None:
        return "."
    return "@"


def refang(text):
    """
    Return (normalized_text, map_start, map_end, replaced).
    For every character of the normalized text we remember where it came
    from in the original text, so offsets and the original defanged form
    can always be recovered.
    """
    out, m_start, m_end, replaced = [], [], [], []
    pos = 0
    for m in _DEFANG_RE.finditer(text):
        for i in range(pos, m.start()):
            out.append(text[i])
            m_start.append(i)
            m_end.append(i + 1)
            replaced.append(False)
        for ch in _replacement(m):
            out.append(ch)
            m_start.append(m.start())
            m_end.append(m.end())
            replaced.append(True)
        pos = m.end()
    for i in range(pos, len(text)):
        out.append(text[i])
        m_start.append(i)
        m_end.append(i + 1)
        replaced.append(False)
    return "".join(out), m_start, m_end, replaced


# ---------------------------------------------------------------------------
# 2. Candidate patterns (regex finds candidates only; validation comes later)
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"\bhttps?://[^\s<>\"'`]+", re.I)
EMAIL_RE = re.compile(
    r"(?<![\w.+%\-])[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,63}(?![\w\-])"
)
ONION_RE = re.compile(r"(?<![\w.\-/@])(?:[a-z0-9\-]+\.)+onion(?![\w\-])", re.I)
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]|\.\d)")
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?!\w)(?!\.\d)")
CVE_RE = re.compile(r"\bCVE[-\u2010-\u2015](\d{4})[-\u2010-\u2015](\d{4,})\b", re.I)
HEX_RE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,128}(?![0-9A-Za-z])")
DOMAIN_RE = re.compile(
    r"(?<![\w@.\-/])"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9\-]{1,59}))"
    r"(\.)?(?![\w\-@(])"
)

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
HASH_CONTEXT_RE = re.compile(
    r"\b(md5|sha-?1|sha-?256|sha-?2|hash|hashes|checksum|digest|ioc|sample)\b", re.I
)
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?")


# ---------------------------------------------------------------------------
# 3. Validators
# ---------------------------------------------------------------------------
def validate_domain(candidate, tlds, in_context=False):
    """
    Syntax-only validation. No DNS lookup is ever made.
    in_context=True means the name is already known to be a hostname
    (inside a URL or an email), so the "looks like a filename" check is skipped.
    Returns (ok, value_or_reason, flags, details).
    """
    flags = []
    d = candidate.strip()
    had_trailing_dot = d.endswith(".")
    if had_trailing_dot:
        d = d[:-1]
    d = d.lower()

    if not d:
        return False, "empty_domain", [], {}
    if len(d) > 253:
        return False, "domain_too_long", [], {}
    labels = d.split(".")
    if len(labels) < 2:
        return False, "single_label_domain", [], {}
    for label in labels:
        if not 1 <= len(label) <= 63:
            return False, "label_length_invalid", [], {}
        if not _LABEL_RE.fullmatch(label):
            return False, "invalid_label_characters", [], {}

    tld = labels[-1]
    if tld.isdigit():
        return False, "numeric_tld", [], {}
    if not in_context and tld in FILE_EXT_STRICT:
        return False, "looks_like_filename", [], {}
    if not in_context and tld in FILE_EXT_AMBIGUOUS:
        flags.append("tld_is_also_file_extension")
    if not (tld in tlds or tld.startswith("xn--")):
        flags.append("unknown_tld")

    details = {
        "tld": tld,
        "label_count": len(labels),
        "subdomain": ".".join(labels[:-2]),
        "had_trailing_dot": had_trailing_dot,
    }
    return True, d, flags, details


def ip_scope(addr):
    """Describe an address. Private/reserved is NOT the same as malicious."""
    if addr.is_unspecified:
        scope = "unspecified"
    elif addr.is_loopback:
        scope = "loopback"
    elif addr.is_link_local:
        scope = "link_local"
    elif addr.is_multicast:
        scope = "multicast"
    elif addr.is_private:
        scope = "private"
    elif addr.is_reserved:
        scope = "reserved"
    elif addr.is_global:
        scope = "global"
    else:
        scope = "other_non_global"
    details = {
        "version": addr.version,
        "scope": scope,
        "is_global": addr.is_global,
        "is_private": addr.is_private,
        "is_loopback": addr.is_loopback,
        "is_link_local": addr.is_link_local,
        "is_multicast": addr.is_multicast,
        "is_reserved": addr.is_reserved,
        "is_unspecified": addr.is_unspecified,
    }
    flags = [] if scope == "global" else ["non_public_ip"]
    return details, flags


def _valid_v3_checksum(service_id):
    """A v3 onion address embeds a checksum, so we can really verify it."""
    try:
        raw = base64.b32decode(service_id.upper())
    except Exception:
        return False
    if len(raw) != 35:
        return False
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:35]
    if version != b"\x03":
        return False
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return checksum == expected


def validate_onion(host):
    """Returns (ok, value_or_reason, flags, details)."""
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(labels) < 2 or labels[-1] != "onion":
        return False, "not_an_onion_host", [], {}
    service = labels[-2]
    if not re.fullmatch(r"[a-z2-7]+", service):
        return False, "invalid_onion_characters", [], {}
    flags = []
    if len(service) == 56:
        if not _valid_v3_checksum(service):
            return False, "invalid_onion_v3_checksum", [], {}
        version = 3
    elif len(service) == 16:
        version = 2
        flags.append("onion_v2_deprecated")
    else:
        return False, "invalid_onion_length", [], {}
    details = {
        "onion_version": version,
        "service_id": service,
        "subdomain": ".".join(labels[:-2]),
    }
    return True, host, flags, details


def _strip_trailing(candidate):
    """Remove sentence punctuation and unbalanced closing brackets."""
    pairs = {")": "(", "]": "[", "}": "{"}
    while candidate:
        last = candidate[-1]
        if last in ".,;:!?'\"":
            candidate = candidate[:-1]
        elif last in pairs and candidate.count(last) > candidate.count(pairs[last]):
            candidate = candidate[:-1]
        else:
            break
    return candidate


# ---------------------------------------------------------------------------
# 4. Per-message working state
# ---------------------------------------------------------------------------
class _State:
    def __init__(self, raw):
        self.raw = raw
        self.norm, self.m_start, self.m_end, self.replaced = refang(raw)
        self.taken = []          # spans (in normalized text) already claimed
        self.iocs = {}           # (type, value) -> ioc dict (deduplicated)
        self.rejected = []
        self._rej_seen = set()

    def free(self, span):
        s, e = span
        return all(e <= ts or s >= te for ts, te in self.taken)

    def take(self, span):
        self.taken.append(span)

    def _orig_span(self, span):
        s, e = span
        return self.m_start[s], self.m_end[e - 1]

    def snippet(self, os_, oe):
        a = max(0, os_ - SNIPPET_RADIUS)
        b = min(len(self.raw), oe + SNIPPET_RADIUS)
        text = re.sub(r"\s+", " ", self.raw[a:b]).strip()
        return ("..." if a > 0 else "") + text + ("..." if b < len(self.raw) else "")

    def add(self, ioc_type, value, span, confidence="high", flags=None, details=None):
        key = (ioc_type, value)
        if key in self.iocs:                      # same indicator again: count it only
            self.iocs[key]["occurrences"] += 1
            return
        os_, oe = self._orig_span(span)
        self.iocs[key] = {
            "type": ioc_type,
            "value": value,                        # normalized
            "original": self.raw[os_:oe],          # exactly as written (maybe defanged)
            "defanged": any(self.replaced[span[0]:span[1]]),
            "start": os_,
            "end": oe,
            "snippet": self.snippet(os_, oe),
            "confidence": confidence,
            "flags": flags or [],
            "details": details or {},
            "validation": {"syntax_valid": True, "verified": False, "verification_source": None},
            "occurrences": 1,
        }

    def reject(self, type_guess, candidate, span, reason, detail=None):
        key = (type_guess, candidate, reason)
        if key in self._rej_seen:
            return
        self._rej_seen.add(key)
        os_, oe = self._orig_span(span)
        self.rejected.append({
            "type_guess": type_guess,
            "candidate": candidate,
            "original": self.raw[os_:oe],
            "reason": reason,
            "detail": detail,
            "start": os_,
            "end": oe,
            "snippet": self.snippet(os_, oe),
        })


# ---------------------------------------------------------------------------
# 5. The extractor
# ---------------------------------------------------------------------------
class IOCExtractor:
    def __init__(self, reference_year=None, tlds=None):
        # reference_year makes CVE year checks deterministic in tests
        self.max_cve_year = (reference_year or date.today().year) + 1
        self.tlds = tlds if tlds is not None else _load_tlds()

    def extract(self, text):
        st = _State(text or "")
        # Order matters: longer / more specific indicators claim their text first.
        self._urls(st)
        self._emails(st)
        self._onions(st)
        self._ipv6(st)
        self._ipv4(st)
        self._cves(st)
        self._hashes(st)
        self._domains(st)
        iocs = sorted(st.iocs.values(), key=lambda x: x["start"])
        return {"iocs": iocs, "rejected": st.rejected}

    # -- host check shared by URLs ------------------------------------------
    def _check_host(self, host):
        """Returns (ok, kind, value_or_reason, flags, details)."""
        try:
            addr = ipaddress.ip_address(host)
            details, flags = ip_scope(addr)
            return True, "ip", str(addr), flags, details
        except ValueError:
            pass
        if host.rstrip(".").endswith(".onion"):
            ok, val, flags, details = validate_onion(host)
            return (ok, "onion", val, flags, details) if ok else (False, "onion", val, [], {})
        ok, val, flags, details = validate_domain(host, self.tlds, in_context=True)
        return (ok, "domain", val, flags, details) if ok else (False, "domain", val, [], {})

    # -- URLs (also onion URLs) ---------------------------------------------
    def _urls(self, st):
        for m in URL_RE.finditer(st.norm):
            cand = _strip_trailing(m.group())
            span = (m.start(), m.start() + len(cand))
            if not st.free(span):
                continue
            st.take(span)
            try:
                parsed = urlparse(cand)
                host = parsed.hostname
                port = parsed.port
            except ValueError as e:
                st.reject("url", cand, span, "invalid_url", str(e))
                continue
            if parsed.scheme.lower() not in ("http", "https") or not host:
                st.reject("url", cand, span, "missing_scheme_or_hostname")
                continue
            ok, kind, val, flags, hdet = self._check_host(host)
            if not ok:
                st.reject("url", cand, span, "invalid_hostname", val)
                continue
            if parsed.username:
                flags = flags + ["url_contains_userinfo"]
            normalized = parsed._replace(
                scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower()
            ).geturl()
            details = {
                "scheme": parsed.scheme.lower(),
                "hostname": val,
                "host_kind": kind,
                "port": port,
                "path": parsed.path,
                "host_details": hdet,
            }
            ioc_type = "onion_url" if kind == "onion" else "url"
            st.add(ioc_type, normalized, span, "high", flags, details)

    # -- emails --------------------------------------------------------------
    def _emails(self, st):
        for m in EMAIL_RE.finditer(st.norm):
            cand = m.group()
            span = (m.start(), m.end())
            if not st.free(span):
                continue
            st.take(span)
            local, domain = cand.rsplit("@", 1)
            if not 1 <= len(local) <= 64:
                st.reject("email", cand, span, "local_part_length_invalid")
                continue
            if local.startswith(".") or local.endswith(".") or ".." in local:
                st.reject("email", cand, span, "local_part_dots_invalid")
                continue
            if len(cand) > 254:
                st.reject("email", cand, span, "email_too_long")
                continue
            ok, dval, flags, ddet = validate_domain(domain, self.tlds, in_context=True)
            if not ok:
                st.reject("email", cand, span, "invalid_email_domain", dval)
                continue
            value = local.lower() + "@" + dval
            details = {"local_part": local.lower(), "domain": dval, "domain_details": ddet}
            # An email is only an indicator of exposure, not a verdict of maliciousness.
            st.add("email", value, span, "high", flags, details)

    # -- bare onion domains ---------------------------------------------------
    def _onions(self, st):
        for m in ONION_RE.finditer(st.norm):
            cand = m.group()
            span = (m.start(), m.end())
            if not st.free(span):
                continue
            st.take(span)
            ok, val, flags, details = validate_onion(cand)
            if not ok:
                st.reject("onion_domain", cand, span, val)
                continue
            st.add("onion_domain", val, span, "high", flags, details)

    # -- IPv6 ------------------------------------------------------------------
    def _ipv6(self, st):
        for m in IPV6_RE.finditer(st.norm):
            cand = m.group()
            span = (m.start(), m.end())
            # Shape pre-filter: times (12:30:45) and MACs (aa:bb:..) are not candidates.
            if len(cand) < 3 or ("::" not in cand and cand.count(":") != 7):
                continue
            if not st.free(span):
                continue
            st.take(span)
            try:
                addr = ipaddress.IPv6Address(cand)
            except ValueError as e:
                st.reject("ipv6", cand, span, "invalid_ipv6", str(e))
                continue
            details, flags = ip_scope(addr)
            st.add("ipv6", str(addr), span, "high", flags, details)

    # -- IPv4 ------------------------------------------------------------------
    def _ipv4(self, st):
        for m in IPV4_RE.finditer(st.norm):
            cand, port = m.group(1), m.group(2)
            span = (m.start(), m.start() + len(cand) + (len(port) + 1 if port else 0))
            if not st.free(span):
                continue
            st.take(span)
            try:
                addr = ipaddress.IPv4Address(cand)
            except ValueError as e:
                st.reject("ipv4", cand, span, "invalid_ipv4", str(e))
                continue
            details, flags = ip_scope(addr)
            if port:
                if int(port) <= 65535:
                    details["port"] = int(port)
                else:
                    flags = flags + ["invalid_port_ignored"]
            st.add("ipv4", str(addr), span, "high", flags, details)

    # -- CVE -------------------------------------------------------------------
    def _cves(self, st):
        for m in CVE_RE.finditer(st.norm):
            span = (m.start(), m.end())
            if not st.free(span):
                continue
            st.take(span)
            year, seq = int(m.group(1)), m.group(2)
            if not 1999 <= year <= self.max_cve_year:
                st.reject("cve", m.group(), span, "cve_year_out_of_range")
                continue
            value = f"CVE-{year}-{seq}"
            # Format is checked only. Descriptions / severity must come from
            # an authoritative source (NVD, MITRE) and are never invented here.
            st.add("cve", value, span, "high", [], {"year": year, "sequence": seq})

    # -- file hashes -----------------------------------------------------------
    def _hashes(self, st):
        for m in HEX_RE.finditer(st.norm):
            cand = m.group()
            span = (m.start(), m.end())
            if not st.free(span):
                continue
            st.take(span)
            htype = HASH_TYPES.get(len(cand))
            if not htype:
                st.reject("hex_string", cand, span, "unsupported_hex_length", str(len(cand)))
                continue
            if cand.isdigit():
                st.reject(htype, cand, span, "all_digits_not_a_hash")
                continue
            if len(set(cand.lower())) == 1:
                st.reject(htype, cand, span, "repeated_character")
                continue
            before = st.norm[max(0, span[0] - 40):span[0]]
            after = st.norm[span[1]:span[1] + 20]
            if HASH_CONTEXT_RE.search(before) or HASH_CONTEXT_RE.search(after):
                confidence, flags = "high", []
            else:
                # A bare 32/40/64 hex string may also be a UUID, token or git commit.
                confidence, flags = "low", ["no_hash_context", "could_be_token_or_id"]
            st.add(htype, cand.lower(), span, confidence, flags, {"length": len(cand)})

    # -- plain domains ----------------------------------------------------------
    def _domains(self, st):
        for m in DOMAIN_RE.finditer(st.norm):
            cand = m.group(1) + (m.group(2) or "")
            span = (m.start(), m.end())
            if not st.free(span):
                continue
            st.take(span)
            ok, val, flags, details = validate_domain(cand, self.tlds, in_context=False)
            if not ok:
                st.reject("domain", cand, span, val)
                continue
            confidence = "low" if flags else "medium"
            details["dns_checked"] = False
            st.add("domain", val, span, confidence, flags, details)


# ---------------------------------------------------------------------------
# 6. Record-level helpers
# ---------------------------------------------------------------------------
_EXTRACTOR = None


def extract_iocs(text, reference_year=None):
    """Convenience wrapper: extract_iocs("text") -> {"iocs": [...], "rejected": [...]}"""
    global _EXTRACTOR
    if reference_year is not None:
        return IOCExtractor(reference_year=reference_year).extract(text)
    if _EXTRACTOR is None:
        _EXTRACTOR = IOCExtractor()
    return _EXTRACTOR.extract(text)


def process_record(record, extractor=None):
    """Keep the whole input record (original message + source metadata) and add IOCs."""
    extractor = extractor or IOCExtractor()
    raw = record.get("message_raw") or record.get("message") or ""
    result = extractor.extract(raw)
    out = dict(record)
    out["iocs"] = result["iocs"]
    out["rejected_candidates"] = result["rejected"]
    out["ioc_summary"] = dict(Counter(i["type"] for i in result["iocs"]))
    return out


def main():
    if len(sys.argv) > 1:                         # quick test: python ioc_extractor.py "text"
        res = extract_iocs(" ".join(sys.argv[1:]))
        print(json.dumps(res, indent=2, ensure_ascii=True))
        return

    extractor = IOCExtractor()
    total = with_iocs = 0
    by_type, by_reason = Counter(), Counter()

    with open(INPUT_FILE, "r", encoding="utf-8") as fin, \
         open(OUTPUT_FILE, "w", encoding="utf-8") as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            out = process_record(json.loads(line), extractor)
            fout.write(json.dumps(out, ensure_ascii=False) + "\n")
            total += 1
            if out["iocs"]:
                with_iocs += 1
            for i in out["iocs"]:
                by_type[i["type"]] += 1
            for r in out["rejected_candidates"]:
                by_reason[r["reason"]] += 1

    print(f"Messages processed:   {total}")
    print(f"Messages with IOCs:   {with_iocs}")
    print("\nIOCs by type:")
    for t, n in by_type.most_common():
        print(f"  {t:<14} {n}")
    print("\nRejected candidates by reason:")
    for r, n in by_reason.most_common():
        print(f"  {r:<30} {n}")
    print(f"\nSaved to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
