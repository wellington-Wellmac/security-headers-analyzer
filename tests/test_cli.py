
import json

import pytest

from security_headers.cli import main


@pytest.fixture
def sample_report():
    return {
        "url": "https://example.com",
        "final_url": "https://example.com",
        "http_status": 200,
        "redirect_count": 0,
        "score": 50,
        "headers": [
            {
                "name": "Strict-Transport-Security",
                "present": True,
                "value": "max-age=31536000",
                "description": "Enforces HTTPS connections.",
                "severity": "HIGH",
            },
            {
                "name": "Content-Security-Policy",
                "present": False,
                "value": None,
                "description": "Helps mitigate XSS and content injection.",
                "severity": "HIGH",
            },
        ],
    }


def test_cli_displays_help(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["security-headers", "--help"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 0

    output = capsys.readouterr().out

    assert "Security Headers Analyzer" in output
    assert "--json" in output


def test_cli_displays_text_report(
    monkeypatch,
    capsys,
    sample_report,
):
    monkeypatch.setattr(
        "sys.argv",
        ["security-headers", "https://example.com"],
    )

    monkeypatch.setattr(
        "security_headers.cli.scan_url",
        lambda url: sample_report,
    )

    main()

    output = capsys.readouterr().out

    assert "SECURITY HEADERS ANALYZER" in output
    assert "URL: https://example.com" in output
    assert "HTTP Status: 200" in output
    assert "Security Score: 50%" in output
    assert "[PRESENT] Strict-Transport-Security" in output
    assert "[MISSING] Content-Security-Policy" in output
    assert "Recommendation:" in output
    assert "Analysis completed." in output


def test_cli_displays_json_report(
    monkeypatch,
    capsys,
    sample_report,
):
    monkeypatch.setattr(
        "sys.argv",
        [
            "security-headers",
            "https://example.com",
            "--json",
        ],
    )

    monkeypatch.setattr(
        "security_headers.cli.scan_url",
        lambda url: sample_report,
    )

    main()

    output = capsys.readouterr().out
    parsed_report = json.loads(output)

    assert parsed_report["url"] == "https://example.com"
    assert parsed_report["http_status"] == 200
    assert parsed_report["score"] == 50
    assert len(parsed_report["headers"]) == 2


def test_cli_handles_invalid_url(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["security-headers", "invalid-url"],
    )

    def raise_invalid_url(url):
        raise ValueError("Invalid URL")

    monkeypatch.setattr(
        "security_headers.cli.scan_url",
        raise_invalid_url,
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "Error: Invalid URL" in captured.err


def test_cli_handles_network_error(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["security-headers", "https://example.com"],
    )

    def raise_connection_error(url):
        raise OSError("Connection failed")

    monkeypatch.setattr(
        "security_headers.cli.scan_url",
        raise_connection_error,
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "Error: Connection failed" in captured.err


def test_cli_does_not_print_recommendation_for_present_header(
    monkeypatch,
    capsys,
    sample_report,
):
    monkeypatch.setattr(
        "sys.argv",
        ["security-headers", "https://example.com"],
    )

    monkeypatch.setattr(
        "security_headers.cli.scan_url",
        lambda url: sample_report,
    )

    main()

    output = capsys.readouterr().out

    present_section = output.split(
        "[PRESENT] Strict-Transport-Security"
    )[1].split("[MISSING]")[0]

    assert "Recommendation:" not in present_section
