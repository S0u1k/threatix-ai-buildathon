import ipaddress
import re
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse


DANGEROUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "rest", "buzz", "country",
    "gq", "cf", "ml", "work", "fit", "surf", "cfd", "sbs"
}

# RFC 2606 & RFC 6761 Special-Use and Reserved Domains for testing and documentation
RESERVED_TLDS = {"example", "invalid", "localhost", "test"}
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}
SYNTHETIC_TEST_SUFFIXES = {".example", ".test", ".invalid", ".localhost", ".cyber"}



SUPPORTED_SCHEMES = {"http", "https"}
SCHEME_FORMAT_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9+\-.]*$")
CONTROL_CHAR_REGEX = re.compile(r"[\x00-\x1f\x7f]")
VALID_ASCII_HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.?$"
)


class URLNormalizer:
    """
    Validates, parses, normalizes, and safely handles URLs without opening or crawling them.
    Treats all incoming target inputs as untrusted.
    """

    @staticmethod
    def sanitize_input(raw_target: str) -> str:
        """Strip whitespace, control characters, and leading/trailing quotes."""
        if not raw_target:
            raise ValueError("Target input cannot be empty.")
        clean = raw_target.strip().strip("'\"`")
        if not clean:
            raise ValueError("Target input cannot be empty.")
        if CONTROL_CHAR_REGEX.search(clean):
            raise ValueError("Target input contains illegal control characters.")
        if len(clean) > 2048:
            raise ValueError("Target input exceeds maximum permissible length (2048 chars).")
        return clean

    @staticmethod
    def defang_url(url: str) -> str:
        """
        Produces a defanged version of a URL safe for display in cybersecurity dashboards:
        e.g., https://malicious.com -> hxxps://malicious[.]com
        """
        defanged = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
        # Defang dots in hostname before path
        if "/" in defanged[8:]:
            prefix, rest = defanged.split("/", 3)[0:3], "/".join(defanged.split("/")[3:])
            host_part = "/".join(prefix)
            host_part = re.sub(r'\.(?=[a-zA-Z0-9])', '[.]', host_part)
            return f"{host_part}/{rest}"
        else:
            return re.sub(r'\.(?=[a-zA-Z0-9])', '[.]', defanged)

    @classmethod
    def normalize_target(cls, raw_target: str) -> Dict[str, Optional[str]]:
        """
        Validates target format and extracts hostname, domain, and normalized URL.
        Does not execute DNS requests or open connections.
        """
        sanitized = cls.sanitize_input(raw_target)

        # Distinguish explicit scheme prefixes from bare domains cleanly.
        authority_prefix = re.split(r"[/?#]", sanitized, maxsplit=1)[0]
        if "://" in sanitized:
            explicit_scheme, remainder = sanitized.split("://", 1)
            scheme_lower = explicit_scheme.lower()
            if not explicit_scheme or not SCHEME_FORMAT_REGEX.match(explicit_scheme):
                raise ValueError(f"Malformed or invalid URL scheme '{explicit_scheme}'.")
            if scheme_lower not in SUPPORTED_SCHEMES:
                raise ValueError(f"Unsupported URL scheme '{explicit_scheme}'. Only HTTP and HTTPS are allowed.")
            if not remainder or not re.split(r"[/?#]", remainder, maxsplit=1)[0]:
                raise ValueError("Target does not contain a valid host or domain name.")
            candidate_url = f"{scheme_lower}://{remainder}"
        elif ":" in authority_prefix and not authority_prefix.startswith("["):
            # Allow bare host:port (e.g. example.com:8080); reject scheme:opaque inputs (e.g. javascript:, ht!tp:).
            maybe_host, maybe_port = authority_prefix.rsplit(":", 1)
            if ":" in maybe_host or not maybe_port.isdigit():
                explicit_scheme = authority_prefix.split(":", 1)[0]
                if not SCHEME_FORMAT_REGEX.match(explicit_scheme) or explicit_scheme.lower() not in SUPPORTED_SCHEMES:
                    raise ValueError(f"Invalid or unsupported URL scheme prefix '{explicit_scheme}'.")
                raise ValueError("Invalid URL structure: Missing '://' after scheme.")
            candidate_url = f"https://{sanitized}"
        else:
            candidate_url = f"https://{sanitized}"

        try:
            parsed = urlparse(candidate_url)
            port = parsed.port
        except ValueError as e:
            raise ValueError(f"Invalid URL structure: {e}")

        if port is not None and (port < 1 or port > 65535):
            raise ValueError(f"Invalid URL port {port}: must be between 1 and 65535.")

        hostname = (parsed.hostname or "").lower()
        if not hostname or not hostname.strip(":"):
            raise ValueError("Target does not contain a valid host or domain name.")

        # Check for invalid characters in host or authority (e.g., whitespace, embedded syntax)
        if any(c in hostname for c in ["<", ">", "\"", " ", "\t", "\r", "\n", ";", "{", "}"]):
            raise ValueError("Hostname contains invalid characters or illegal syntax.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Embedded credentials in URL authority are not allowed.")

        # Identify IP literal
        is_ip = False
        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            ascii_host = hostname
            if not ascii_host.isascii():
                try:
                    ascii_host = hostname.encode("idna").decode("ascii")
                except UnicodeError as exc:
                    raise ValueError(f"Hostname contains invalid characters or illegal syntax: {exc}")
            if not VALID_ASCII_HOSTNAME_REGEX.match(ascii_host):
                raise ValueError("Hostname contains invalid characters or illegal syntax.")

        # Extract registrable domain (simplified eTLD+1 extraction)
        domain = hostname
        tld = ""
        if not is_ip:
            parts = hostname.split(".")
            if len(parts) >= 2:
                # Handle multi-part suffixes like .co.uk, .gov.in
                if len(parts) >= 3 and parts[-2] in ["co", "com", "org", "gov", "edu", "net", "ac"]:
                    domain = ".".join(parts[-3:])
                    tld = parts[-1]
                else:
                    domain = ".".join(parts[-2:])
                    tld = parts[-1]
            else:
                domain = hostname
                tld = ""

        # Reconstruct normalized URL with safe path
        normalized_url = f"{parsed.scheme}://{hostname}"
        if parsed.port and parsed.port not in [80, 443]:
            normalized_url += f":{parsed.port}"
        normalized_url += parsed.path or "/"
        if parsed.query:
            normalized_url += f"?{parsed.query}"

        # Identify synthetic testing / documentation domain (RFC 2606)
        is_synthetic = (
            (tld.lower() in RESERVED_TLDS)
            or (domain.lower() in RESERVED_DOMAINS)
            or any(hostname.endswith(sfx) for sfx in SYNTHETIC_TEST_SUFFIXES)
        )

        return {
            "original": sanitized,
            "normalized_url": normalized_url,
            "hostname": hostname,
            "domain": domain,
            "tld": tld,
            "is_ip_literal": is_ip,
            "is_synthetic": is_synthetic,
            "defanged_url": cls.defang_url(normalized_url),
            "scheme": parsed.scheme,
            "port": parsed.port,
            "path": parsed.path or "/",
            "query": parsed.query or ""
        }
