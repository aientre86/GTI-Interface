"""Indicator of Compromise (IOC) and CVE auto-detection and parsing utilities.

Supports bulk parsing from raw text or CSV files, automatic refanging of
defanged indicators, deduplication, and classification into:
- hash (MD5, SHA-1, SHA-256)
- cve (CVE-YYYY-NNNN+)
- ip (IPv4, IPv6)
- url (HTTP/HTTPS/FTP URLs)
- domain (Domain names / hostnames)
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass, asdict
from typing import Any, Literal
from urllib.parse import urlparse

IndicatorType = Literal["hash", "domain", "ip", "url", "cve", "unknown"]

# Regular expressions for classification
CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
MD5_REGEX = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_REGEX = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")

# Domain validation: standard labels separated by dots, TLD at least 2 alpha chars
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

# Common file extensions that might be mistaken for domains if bare filenames are pasted
COMMON_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "py", "sh",
    "elf", "apk", "ipa", "dmg", "pkg", "msi", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "pdf", "rtf", "txt", "csv", "json", "xml", "yaml", "yml",
    "zip", "rar", "7z", "tar", "gz", "bz2", "iso", "img", "lnk", "hta", "scr",
    "cpl", "pif", "reg", "cab", "dmp", "log", "tmp", "dat", "bin", "bak",
}

# Candidate CSV header names that likely hold indicators
CSV_IOC_HEADER_HINTS = {
    "ioc", "iocs", "indicator", "indicators", "value", "values", "observable",
    "observables", "artifact", "artifacts", "target", "entity", "query",
    "hash", "hashes", "md5", "sha1", "sha256", "domain", "domains", "host",
    "hostname", "fqdn", "ip", "ips", "ip_address", "ipaddress", "src_ip",
    "dst_ip", "url", "urls", "uri", "cve", "cves", "vulnerability", "vuln",
}


@dataclass
class ParsedIndicator:
    """Represents a single parsed and classified indicator."""

    raw_input: str
    indicator: str
    indicator_type: IndicatorType
    subtype: str
    mcp_tool: str
    valid: bool = True
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def refang_indicator(text: str) -> str:
    """Refangs common defanged indicator formats used in threat intel reports."""
    s = text.strip()
    # Strip surrounding quotes or brackets if wrapping the entire token
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1].strip()
    if s.startswith("<") and s.endswith(">"):
        s = s[1:-1].strip()

    # Replace hxxp / hxxps / fxp schemes
    s = re.sub(r"^hxxps(?=\[:\]|://|:)", "https", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp(?=\[:\]|://|:)", "http", s, flags=re.IGNORECASE)
    s = re.sub(r"^fxp(?=\[:\]|://|:)", "ftp", s, flags=re.IGNORECASE)

    # Replace bracketed/parenthesized schemes and slashes
    s = re.sub(r"\[:\]//", "://", s)
    s = re.sub(r"\[:\]", ":", s)
    s = re.sub(r"\[/\]", "/", s)

    # Replace bracketed or parenthesized dots: [.], (.), [dot], (dot)
    s = re.sub(r"\[\.\]", ".", s)
    s = re.sub(r"\(\.\)", ".", s)
    s = re.sub(r"\[dot\]", ".", s, flags=re.IGNORECASE)
    s = re.sub(r"\(dot\)", ".", s, flags=re.IGNORECASE)

    return s.strip()


def classify_indicator(raw_value: str) -> ParsedIndicator:
    """Classifies a single indicator string into hash, cve, ip, url, domain, or unknown."""
    cleaned = refang_indicator(raw_value)
    if not cleaned:
        return ParsedIndicator(
            raw_input=raw_value,
            indicator="",
            indicator_type="unknown",
            subtype="Empty",
            mcp_tool="",
            valid=False,
            error="Empty input",
        )

    # 1. Check CVE
    if CVE_REGEX.match(cleaned):
        normalized_cve = cleaned.upper()
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=normalized_cve,
            indicator_type="cve",
            subtype="CVE",
            mcp_tool="",
            valid=False,
            error="CVE enrichment is disabled (only hash, domain, IP and URL are supported).",
        )

    # 2. Check File Hashes (MD5, SHA-1, SHA-256)
    if MD5_REGEX.match(cleaned):
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=cleaned.lower(),
            indicator_type="hash",
            subtype="MD5",
            mcp_tool="get_file_report",
            valid=True,
        )
    if SHA1_REGEX.match(cleaned):
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=cleaned.lower(),
            indicator_type="hash",
            subtype="SHA-1",
            mcp_tool="get_file_report",
            valid=True,
        )
    if SHA256_REGEX.match(cleaned):
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=cleaned.lower(),
            indicator_type="hash",
            subtype="SHA-256",
            mcp_tool="get_file_report",
            valid=True,
        )

    # 3. Check explicit URLs (with scheme)
    if re.match(r"^(https?|ftp)://", cleaned, flags=re.IGNORECASE):
        parsed_url = urlparse(cleaned)
        if parsed_url.netloc:
            return ParsedIndicator(
                raw_input=raw_value,
                indicator=cleaned,
                indicator_type="url",
                subtype=parsed_url.scheme.upper(),
                mcp_tool="get_url_report",
                valid=True,
            )

    # 4. Check IP address (IPv4 or IPv6)
    # Strip surrounding brackets for IPv6 like [2001:db8::1]
    ip_candidate = cleaned[1:-1] if (cleaned.startswith("[") and cleaned.endswith("]")) else cleaned
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
        subtype = "IPv4" if isinstance(ip_obj, ipaddress.IPv4Address) else "IPv6"
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=str(ip_obj),
            indicator_type="ip",
            subtype=subtype,
            mcp_tool="get_ip_address_report",
            valid=True,
        )
    except ValueError:
        pass

    # 5. Check URL without scheme (e.g. domain.com/path/to/payload or IP:port/path)
    if "/" in cleaned or "?" in cleaned:
        candidate_with_scheme = f"http://{cleaned}"
        parsed_url = urlparse(candidate_with_scheme)
        host = parsed_url.hostname or ""
        is_valid_host = False
        if host:
            try:
                ipaddress.ip_address(host)
                is_valid_host = True
            except ValueError:
                if DOMAIN_REGEX.match(host):
                    is_valid_host = True
        if is_valid_host and (parsed_url.path not in ("", "/") or parsed_url.query):
            return ParsedIndicator(
                raw_input=raw_value,
                indicator=candidate_with_scheme,
                indicator_type="url",
                subtype="URL (assumed HTTP)",
                mcp_tool="get_url_report",
                valid=True,
            )

    # 6. Check Domain Name
    # Strip trailing dot or trailing slash if bare domain
    domain_candidate = cleaned.rstrip("/").rstrip(".")
    if DOMAIN_REGEX.match(domain_candidate):
        tld = domain_candidate.rsplit(".", 1)[-1].lower()
        # Avoid classifying simple 2-part filenames like "malware.exe" as domains
        parts = domain_candidate.split(".")
        if len(parts) == 2 and tld in COMMON_FILE_EXTENSIONS:
            return ParsedIndicator(
                raw_input=raw_value,
                indicator=cleaned,
                indicator_type="unknown",
                subtype="Filename (not a hash/domain)",
                mcp_tool="",
                valid=False,
                error=f"'{cleaned}' looks like a filename rather than a domain or hash.",
            )
        return ParsedIndicator(
            raw_input=raw_value,
            indicator=domain_candidate.lower(),
            indicator_type="domain",
            subtype="Domain",
            mcp_tool="get_domain_report",
            valid=True,
        )

    return ParsedIndicator(
        raw_input=raw_value,
        indicator=cleaned,
        indicator_type="unknown",
        subtype="Unrecognized",
        mcp_tool="",
        valid=False,
        error="Could not auto-detect as Hash (MD5/SHA1/SHA256), Domain, IP, URL, or CVE.",
    )


def parse_bulk_text(text: str, deduplicate: bool = True) -> list[ParsedIndicator]:
    """Parses bulk text input (newline, comma, semicolon, or whitespace separated)."""
    if not text or not text.strip():
        return []

    tokens: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments if preceded by whitespace
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        # Split line by commas, semicolons, or whitespace
        parts = [p.strip() for p in re.split(r"[,;\s]+", line) if p.strip()]
        tokens.extend(parts)

    results: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    for token in tokens:
        parsed = classify_indicator(token)
        key = (parsed.indicator_type, parsed.indicator.lower())
        if deduplicate and key in seen:
            continue
        seen.add(key)
        results.append(parsed)

    return results


def parse_csv_content(
    csv_content: str | bytes,
    deduplicate: bool = True,
    column_name: str | None = None,
) -> list[ParsedIndicator]:
    """Parses indicators from CSV file content.

    Automatically detects indicator columns if `column_name` is not specified,
    or scans all cells for valid indicators.
    """
    if isinstance(csv_content, bytes):
        text = csv_content.decode("utf-8-sig", errors="replace")
    else:
        text = csv_content

    if not text or not text.strip():
        return []

    sio = io.StringIO(text.strip())
    try:
        sample = text[:4096]
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = list(csv.reader(sio, dialect=dialect))
    if not reader:
        return []

    header = [h.strip() for h in reader[0]]
    header_lower = [h.lower() for h in header]

    # Determine if row 0 is a header row or already contains valid indicators
    first_row_valid_count = sum(1 for cell in header if cell and classify_indicator(cell).valid)
    has_header = first_row_valid_count == 0 or any(h in CSV_IOC_HEADER_HINTS for h in header_lower)

    data_rows = reader[1:] if has_header else reader

    target_col_indices: list[int] = []
    if has_header and column_name and column_name.lower() in header_lower:
        target_col_indices = [header_lower.index(column_name.lower())]
    elif has_header:
        # Match known IOC column names
        matched = [idx for idx, h in enumerate(header_lower) if h in CSV_IOC_HEADER_HINTS]
        if matched:
            target_col_indices = matched

    results: list[ParsedIndicator] = []
    seen: set[tuple[str, str]] = set()

    for row in data_rows:
        if not row or all(not c.strip() for c in row):
            continue

        if target_col_indices:
            cells_to_check = [row[i].strip() for i in target_col_indices if i < len(row) and row[i].strip()]
            # If matched specific columns, include even invalid ones for user visibility unless empty
            for cell in cells_to_check:
                for sub_token in re.split(r"[\s;]+", cell):
                    if not sub_token:
                        continue
                    parsed = classify_indicator(sub_token)
                    key = (parsed.indicator_type, parsed.indicator.lower())
                    if deduplicate and key in seen:
                        continue
                    seen.add(key)
                    results.append(parsed)
        else:
            # Scan all cells in the row; if only 1 column exists, parse it directly;
            # if multiple columns exist, extract any cell that classifies as a valid indicator
            if len(row) == 1:
                cell = row[0].strip()
                if cell and not cell.startswith("#"):
                    parsed = classify_indicator(cell)
                    key = (parsed.indicator_type, parsed.indicator.lower())
                    if not (deduplicate and key in seen):
                        seen.add(key)
                        results.append(parsed)
            else:
                for cell in row:
                    cell_str = cell.strip()
                    if not cell_str:
                        continue
                    parsed = classify_indicator(cell_str)
                    if parsed.valid:
                        key = (parsed.indicator_type, parsed.indicator.lower())
                        if not (deduplicate and key in seen):
                            seen.add(key)
                            results.append(parsed)

    return results
