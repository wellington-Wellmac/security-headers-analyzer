# Security Headers Analyzer

[![Security Headers Analyzer CI](https://github.com/wellington-Wellmac/security-headers-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/wellington-Wellmac/security-headers-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.13-blue)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

A lightweight Python security tool for analyzing HTTP security headers in web applications.

The project was developed as part of a practical Cybersecurity Engineering portfolio, focusing on secure software development, application security fundamentals, automated testing, and DevSecOps practices.

## Overview

Security Headers Analyzer inspects HTTP responses and identifies the presence or absence of six important HTTP security headers.

The tool provides a security header coverage score, recommendations for missing headers, and structured JSON output for automation and integration purposes.

It is designed for developers, security engineers, and application security professionals who want to evaluate basic HTTP security header configurations.

## Features

- HTTP and HTTPS URL validation.
- Security header detection.
- Case-insensitive HTTP header analysis.
- Security coverage score (0–100%).
- Human-readable analysis reports.
- JSON output for automation and integration.
- HTTP redirect handling with a maximum of five redirects.
- Same-origin redirect validation.
- Cross-origin redirect rejection.
- HTTPS-to-HTTP downgrade protection.
- Request timeout configuration.
- TLS certificate verification enabled.
- Automated unit and integration-oriented tests.
- Static code analysis with Ruff and Bandit.
- Continuous Integration with GitHub Actions.

## Security Headers Analyzed

| Header | Purpose |
|---|---|
| Strict-Transport-Security | Helps enforce HTTPS connections. |
| Content-Security-Policy | Helps mitigate content injection and XSS risks. |
| X-Content-Type-Options | Helps prevent MIME-type sniffing. |
| X-Frame-Options | Helps mitigate clickjacking attacks. |
| Referrer-Policy | Controls referrer information disclosure. |
| Permissions-Policy | Controls access to browser features and APIs. |

## Technology Stack

- Python 3.13
- Requests
- Pytest
- Pytest-Cov
- Ruff
- Bandit
- GitHub Actions

## Project Structure

```text
security-headers-analyzer/
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── src/
│   └── security_headers/
│       ├── __init__.py
│       ├── analyzer.py
│       └── cli.py
│
├── tests/
│   ├── test_analyzer.py
│   └── test_cli.py
│
├── reports/
│
├── .gitignore
├── pyproject.toml
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.10 or later (Python 3.13 is used in the CI pipeline).
- pip.
- Git.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/wellington-Wellmac/security-headers-analyzer.git
cd security-headers-analyzer
```

### 2. Create a virtual environment

Windows:

```powershell
python -m venv .venv
```

Linux:

```bash
python3 -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Windows CMD:

```cmd
.venv\Scripts\activate.bat
```

Linux:

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

## Usage

### Analyze a website

```bash
security-headers https://example.com
```

The tool displays:

- Target URL.
- Final URL.
- HTTP response status.
- Redirect count.
- Security header coverage score.
- Detected headers.
- Missing headers.
- Recommendations.

### Generate JSON output

```bash
security-headers https://example.com --json
```

JSON output includes:

- `url`
- `final_url`
- `http_status`
- `redirect_count`
- `score`
- `headers`

Each analyzed header contains its name, presence status, value, description, and severity.

## Security Score

The score represents the percentage of analyzed security headers present in the HTTP response.

The calculation is based on six headers:

```text
Score = (Present security headers / 6) * 100
```

For example:

- 6 headers present: 100%.
- 3 headers present: 50%.
- 0 headers present: 0%.

**Important:** This score measures header presence only. It does not validate whether the header values contain secure or appropriate policies.

## Automated Testing

Run the complete test suite:

```bash
python -m pytest -v
```

Generate a coverage report:

```bash
python -m pytest --cov=security_headers --cov-branch --cov-report=term-missing --cov-report=html
```

The HTML coverage report is generated in:

```text
htmlcov/index.html
```

### Quality and Security Checks

Run Ruff:

```bash
ruff check .
```

Run Bandit against production source code:

```bash
bandit -r src
```

Compile Python files:

```bash
python -m compileall -q src tests
```

## Continuous Integration

This project uses GitHub Actions to automatically execute quality and security checks.

The CI pipeline runs on:

- Ubuntu Linux.
- Windows.
- Python 3.13.

The workflow includes:

1. Dependency installation.
2. Automated tests.
3. Code coverage reporting.
4. Ruff static analysis.
5. Bandit security analysis.
6. Python compilation validation.

The pipeline is triggered by pushes, pull requests, and manual workflow execution.

[View GitHub Actions](https://github.com/wellington-Wellmac/security-headers-analyzer/actions)

## Security Considerations and Limitations

This tool is intended for defensive security analysis and educational purposes.

- Only analyze systems you own or have explicit authorization to assess.
- HTTPS certificate verification remains enabled.
- Cross-origin redirects are rejected.
- HTTPS-to-HTTP downgrade redirects are rejected.
- The scanner limits redirect processing to five redirects.
- Network requests use configured connection and read timeouts.
- Header presence does not guarantee that a web application is secure.
- Header values are not currently evaluated against a complete security policy.
- This tool does not replace penetration testing, vulnerability assessment, or a comprehensive security audit.

## Development Goals

Planned improvements:

- Detailed Content-Security-Policy analysis.
- Header value validation.
- Additional security recommendations.
- HTML report generation.
- Batch URL analysis.
- API integration.
- Docker support.
- Expanded automated security testing.

## Author

**Wellington Machado**

Software Developer | Cybersecurity Engineering | Application Security | DevSecOps

GitHub: [@wellington-Wellmac](https://github.com/wellington-Wellmac)

Project: [Security Headers Analyzer](https://github.com/wellington-Wellmac/security-headers-analyzer)

---

Developed for learning, experimentation, and professional portfolio development in Cybersecurity Engineering.
