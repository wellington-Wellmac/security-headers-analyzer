
import argparse
import json
import sys

from security_headers.analyzer import scan_url


def main():
    parser = argparse.ArgumentParser(
        description="Security Headers Analyzer"
    )

    parser.add_argument(
        "url",
        help="Authorized HTTP or HTTPS URL to analyze",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Display results in JSON format",
    )

    args = parser.parse_args()

    try:
        report = scan_url(args.url)

        if args.json:
            print(json.dumps(report, indent=4))
            return

        print("\n=== SECURITY HEADERS ANALYZER ===")
        print(f"URL: {report['url']}")
        print(f"HTTP Status: {report['http_status']}")
        print(f"Security Score: {report['score']}%")
        print("\n=== HEADER ANALYSIS ===")

        for header in report["headers"]:
            status = "PRESENT" if header["present"] else "MISSING"

            print(
                f"[{status}] {header['name']} "
                f"| Severity: {header['severity']}"
            )

            if not header["present"]:
                print(f"  Recommendation: {header['description']}")

        print("\nAnalysis completed.")

    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
