
from unittest.mock import Mock, patch

import pytest
import requests

from security_headers.analyzer import (
    SECURITY_HEADERS,
    _same_origin,
    analyze_headers,
    scan_url,
    validate_url,
)

# ============================================================
# URL VALIDATION TESTS
# ============================================================

def test_valid_https_url():
    assert validate_url("https://example.com") == "https://example.com"


def test_valid_http_url():
    assert validate_url("http://example.com") == "http://example.com"


def test_url_with_whitespace():
    assert validate_url(" https://example.com ") == "https://example.com"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "ftp://example.com",
        "https://",
        "javascript:alert(1)",
        "https://user:password@example.com",
        "https://example.com:invalid",
        "https://example.com:99999",
        "https://example.com/" + "a" * 2048,
    ],
)
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        validate_url(url)


def test_url_with_valid_custom_port():
    assert validate_url("https://example.com:8443") == (
        "https://example.com:8443"
    )


# ============================================================
# SECURITY HEADERS TESTS
# ============================================================

def test_all_headers_missing():
    results = analyze_headers({})

    assert len(results) == len(SECURITY_HEADERS)
    assert all(not result.present for result in results)


def test_all_headers_present():
    headers = {
        key: "test-value"
        for key in SECURITY_HEADERS
    }

    results = analyze_headers(headers)

    assert all(result.present for result in results)


def test_header_names_are_case_insensitive():
    results = analyze_headers({
        "Content-Security-Policy": "default-src 'self'"
    })

    csp = next(
        result for result in results
        if result.name == "Content-Security-Policy"
    )

    assert csp.present
    assert csp.value == "default-src 'self'"


def test_header_values_are_preserved():
    headers = {
        "X-Content-Type-Options": "nosniff"
    }

    results = analyze_headers(headers)

    result = next(
        item for item in results
        if item.name == "X-Content-Type-Options"
    )

    assert result.value == "nosniff"


def test_result_serialization():
    result = analyze_headers({})[0]

    data = result.to_dict()

    assert "name" in data
    assert "present" in data
    assert "value" in data
    assert "description" in data
    assert "severity" in data


# ============================================================
# SAME ORIGIN TESTS
# ============================================================

def test_same_origin_accepts_same_domain():
    assert _same_origin(
        "https://example.com",
        "https://example.com/page"
    )


def test_same_origin_rejects_different_domain():
    assert not _same_origin(
        "https://example.com",
        "https://other.com"
    )


def test_same_origin_rejects_different_port():
    assert not _same_origin(
        "https://example.com",
        "https://example.com:8443"
    )


def test_same_origin_accepts_default_https_port():
    assert _same_origin(
        "https://example.com",
        "https://example.com:443"
    )


def test_same_origin_rejects_different_scheme():
    assert not _same_origin(
        "https://example.com",
        "http://example.com"
    )


# ============================================================
# HTTP SCAN TESTS
# ============================================================

@patch("security_headers.analyzer.requests.get")
def test_scan_url_success(mock_get):
    response = Mock()

    response.headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
    }

    response.status_code = 200
    response.url = "https://example.com"

    mock_get.return_value = response

    report = scan_url("https://example.com")

    assert report["http_status"] == 200
    assert report["score"] >= 0
    assert len(report["headers"]) == 6
    assert report["redirect_count"] == 0

    response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_url_network_error(mock_get):
    mock_get.side_effect = requests.ConnectionError(
        "Connection failed"
    )

    with pytest.raises(requests.ConnectionError):
        scan_url("https://example.com")


@patch("security_headers.analyzer.requests.get")
def test_scan_rejects_cross_origin_redirect(mock_get):
    response = Mock()

    response.status_code = 302
    response.headers = {
        "Location": "https://other.com"
    }

    mock_get.return_value = response

    with pytest.raises(ValueError, match="Cross-origin"):
        scan_url("https://example.com")

    response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_rejects_https_downgrade(mock_get):
    response = Mock()

    response.status_code = 302
    response.headers = {
        "Location": "http://example.com"
    }

    mock_get.return_value = response

    with pytest.raises(ValueError, match="HTTPS to HTTP"):
        scan_url("https://example.com")

    response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_accepts_same_origin_redirect(mock_get):
    redirect = Mock()

    redirect.status_code = 301
    redirect.headers = {
        "Location": "/security"
    }

    final_response = Mock()

    final_response.status_code = 200
    final_response.headers = {
        "Content-Security-Policy": "default-src 'self'"
    }

    mock_get.side_effect = [
        redirect,
        final_response
    ]

    report = scan_url("https://example.com")

    assert report["http_status"] == 200
    assert report["redirect_count"] == 1
    assert report["final_url"] == "https://example.com/security"

    redirect.close.assert_called_once()
    final_response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_rejects_redirect_without_location(mock_get):
    response = Mock()

    response.status_code = 302
    response.headers = {}

    mock_get.return_value = response

    report = scan_url("https://example.com")

    assert report["http_status"] == 302
    assert report["redirect_count"] == 0

    response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_rejects_invalid_redirect_scheme(mock_get):
    response = Mock()

    response.status_code = 302
    response.headers = {
        "Location": "javascript:alert(1)"
    }

    mock_get.return_value = response

    with pytest.raises(ValueError):
        scan_url("https://example.com")

    response.close.assert_called_once()


@patch("security_headers.analyzer.requests.get")
def test_scan_uses_secure_request_settings(mock_get):
    response = Mock()

    response.status_code = 200
    response.headers = {}

    mock_get.return_value = response

    scan_url("https://example.com")

    mock_get.assert_called_once()

    _, kwargs = mock_get.call_args

    assert kwargs["allow_redirects"] is False
    assert kwargs["verify"] is True
    assert kwargs["timeout"] == (5, 10)


# ============================================================
# REDIRECT LIMIT TEST
# ============================================================

@patch("security_headers.analyzer.requests.get")
def test_scan_rejects_too_many_redirects(mock_get):
    response = Mock()

    response.status_code = 302
    response.headers = {
        "Location": "/next"
    }

    mock_get.return_value = response

    with pytest.raises(ValueError, match="Maximum redirect"):
        scan_url("https://example.com")

    assert mock_get.call_count == 6
