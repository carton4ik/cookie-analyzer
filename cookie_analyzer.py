import json
import os
from datetime import datetime
from collections import Counter


class CookieAnalyzer:
    def __init__(self, file_path):
        self.file_path = file_path
        self.cookies = []

    def load_cookies(self):
        if not os.path.exists(self.file_path):
            print(f"File {self.file_path} not found")
            return False

        with open(self.file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()

        for line in lines:
            line = line.strip()
            if line.startswith('#') or not line:
                continue

            parts = line.split('\t')
            if len(parts) >= 7:
                cookie = {
                    'domain': parts[0],
                    'path': parts[2],
                    'secure': parts[3] == 'TRUE',
                    'expiration': int(parts[4]),
                    'name': parts[5],
                    'value': parts[6]
                }
                self.cookies.append(cookie)

        print(f"Loaded {len(self.cookies)} cookies")
        return True

    def analyze(self):
        if not self.cookies:
            return {}

        domains = [c['domain'] for c in self.cookies]
        names = [c['name'] for c in self.cookies]
        secure = [c for c in self.cookies if c['secure']]

        now = datetime.now().timestamp()
        expired = [c for c in self.cookies if c['expiration'] < now and c['expiration'] != 0]

        return {
            'total': len(self.cookies),
            'unique_domains': len(set(domains)),
            'secure_count': len(secure),
            'expired_count': len(expired),
            'top_domains': Counter(domains).most_common(5),
            'top_names': Counter(names).most_common(5)
        }

    def print_report(self):
        stats = self.analyze()

        print("\n" + "=" * 50)
        print("COOKIE ANALYSIS REPORT")
        print("=" * 50)
        print(f"File: {self.file_path}")
        print(f"Total cookies: {stats['total']}")
        print(f"Unique domains: {stats['unique_domains']}")
        print(f"Secure cookies: {stats['secure_count']}")
        print(f"Expired cookies: {stats['expired_count']}")

        print("\nTop domains:")
        for domain, count in stats['top_domains']:
            print(f"  {domain}: {count}")

        print("\nTop cookie names:")
        for name, count in stats['top_names']:
            print(f"  {name}: {count}")
        print("=" * 50)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python cookie_analyzer.py <cookie_file>")
        sys.exit(1)

    analyzer = CookieAnalyzer(sys.argv[1])
    if analyzer.load_cookies():
        analyzer.print_report()