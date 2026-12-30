#!/usr/bin/env python3
"""
Security Headers Checker
Check HTTP security headers
"""

import requests
import argparse
from colorama import init, Fore, Style

init(autoreset=True)


class SecurityHeadersChecker:
    def __init__(self, url):
        self.url = url
        self.headers = {
            "Strict-Transport-Security": {
                "description": "HSTS - Forces HTTPS",
                "severity": "HIGH",
            },
            "Content-Security-Policy": {
                "description": "CSP - Prevents XSS",
                "severity": "HIGH",
            },
            "X-Frame-Options": {
                "description": "Clickjacking protection",
                "severity": "MEDIUM",
            },
            "X-Content-Type-Options": {
                "description": "MIME sniffing protection",
                "severity": "MEDIUM",
            },
            "Referrer-Policy": {
                "description": "Referrer information control",
                "severity": "LOW",
            },
            "Permissions-Policy": {
                "description": "Browser feature control",
                "severity": "LOW",
            },
        }

    def check(self):
        """Check security headers"""
        print(f"{Fore.CYAN}[*] Checking security headers for: {self.url}\n")

        try:
            response = requests.get(self.url, timeout=10, verify=False)
            response_headers = {k.lower(): v for k, v in response.headers.items()}

            score = 0
            max_score = len(self.headers)

            for header, info in self.headers.items():
                header_lower = header.lower()

                if header_lower in response_headers:
                    print(f"{Fore.GREEN}[✓] {header}: PRESENT")
                    print(f"    {info['description']}")
                    print(f"    Value: {response_headers[header_lower][:50]}...")
                    score += 1
                else:
                    severity_color = Fore.RED if info["severity"] == "HIGH" else Fore.YELLOW
                    print(f"{severity_color}[✗] {header}: MISSING")
                    print(f"    {info['description']}")
                    print(f"    Severity: {info['severity']}")

                print()

            # Calculate score
            percentage = (score / max_score) * 100

            print(f"{Fore.CYAN}{'='*60}")
            print(f"{Fore.CYAN}Security Score: {score}/{max_score} ({percentage:.1f}%)")

            if percentage >= 80:
                print(f"{Fore.GREEN}[✓] Excellent security headers!")
            elif percentage >= 60:
                print(f"{Fore.YELLOW}[!] Good, but can be improved")
            else:
                print(f"{Fore.RED}[✗] Poor security headers - action required")

            return score, max_score

        except Exception as e:
            print(f"{Fore.RED}[✗] Error: {str(e)}")
            return 0, 0


def main():
    parser = argparse.ArgumentParser(description="Security Headers Checker")
    parser.add_argument("--url", required=True, help="Target URL")
    args = parser.parse_args()

    checker = SecurityHeadersChecker(args.url)
    checker.check()


if __name__ == "__main__":
    main()
