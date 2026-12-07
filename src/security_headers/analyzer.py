
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "description": "Enforces HTTPS connections.",
        "severity": "HIGH",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "description": "Helps mitigate XSS and content injection.",
        "severity": "HIGH",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME type sniffing.",
        "severity": "MEDIUM",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "description": "Helps prevent clickjacking.",
        "severity": "MEDIUM",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "description": "Controls referrer information.",
        "severity": "LOW",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "description": "Controls browser features.",
        "severity": "LOW",
    },
}

REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5


@dataclass
class HeaderResult:
    name: str
    present: bool
    value: str | None
    description: str
    severity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "value": self.value,
            "description": self.description,
            "severity": self.severity,
        }


def validate_url(url: str) -> str:
    """Validate an HTTP or HTTPS URL."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty.")

    url = url.strip()

    if len(url) > 2048:
        raise ValueError("URL exceeds the maximum allowed length.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL format.") from error

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not hostname:
        raise ValueError("URL must contain a valid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port.")

    return url


def _same_origin(source: str, destination: str) -> bool:
    """Check whether two URLs have the same scheme, host and port."""
    source_parts = urlsplit(source)
    destination_parts = urlsplit(destination)

    def effective_port(parsed):
        if parsed.port is not None:
            return parsed.port
        return 443 if parsed.scheme.lower() == "https" else 80

    return (
        source_parts.scheme.lower() == destination_parts.scheme.lower()
        and source_parts.hostname.lower()
        == destination_parts.hostname.lower()
        and effective_port(source_parts) == effective_port(destination_parts)
    )


def analyze_headers(headers: Any) -> list[HeaderResult]:
    """Analyze HTTP response headers."""
    normalized = {
        str(key).lower(): str(value)
        for key, value in headers.items()
    }

    results = []

    for key, config in SECURITY_HEADERS.items():
        value = normalized.get(key)

        results.append(
            HeaderResult(
                name=config["name"],
                present=value is not None,
                value=value,
                description=config["description"],
                severity=config["severity"],
            )
        )

    return results



def scan_url(url: str) -> dict:
    """
    Scan an HTTP/HTTPS URL and analyze its security headers.

    Redirects are restricted to the same origin. HTTPS-to-HTTP
    downgrades and invalid redirect destinations are rejected.
    """
    original_url = validate_url(url)
    current_url = original_url
    redirect_count = 0

    while True:
        response = requests.get(
            current_url,
            timeout=(5, 10),
            allow_redirects=False,
            verify=True,
        )
        try:
            next_url = None

            if response.status_code in REDIRECT_CODES:
                location = response.headers.get("Location")

                if location:
                    if redirect_count >= MAX_REDIRECTS:
                        raise ValueError(
                            "Maximum redirect limit exceeded."
                        )

                    # Resolve relative redirect locations.
                    next_url = validate_url(
                        urljoin(current_url, location)
                    )

                    source_scheme = urlsplit(
                        current_url
                    ).scheme.lower()

                    destination_scheme = urlsplit(
                        next_url
                    ).scheme.lower()

                    # Check HTTPS downgrade BEFORE checking origin.
                    if (
                        source_scheme == "https"
                        and destination_scheme == "http"
                    ):
                        raise ValueError(
                            "HTTPS to HTTP redirects are not allowed."
                        )

                    if not _same_origin(current_url, next_url):
                        raise ValueError(
                            "Cross-origin redirects are not allowed."
                        )

            # No redirect, or redirect without Location:
            # analyze the current response.
            if next_url is None:
                header_results = analyze_headers(response.headers)

                present_count = sum(
                    1 for header in header_results if header.present
                )

                score = round(
                    (present_count / len(SECURITY_HEADERS)) * 100
                )

                return {
                    "url": original_url,
                    "final_url": current_url,
                    "http_status": response.status_code,
                    "redirect_count": redirect_count,
                    "score": score,
                    "headers": [
                        header.to_dict()
                        for header in header_results
                    ],
                }

        finally:
            # Always close the response, including invalid redirects.
            response.close()

        current_url = next_url
        redirect_count += 1

