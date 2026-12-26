#!/usr/bin/env python3
"""WP Mailster plugin mock (CVE-2024-53804).

WPMAILSTER_MODE
  vuln     readme.txt announces 1.8.16.0 and the predictable CSV exports
           view/csv/list1.csv and group1.csv are publicly readable
  patched  readme.txt announces 1.8.17.0 and no predictable CSV export exists
WPMAILSTER_LEFTOVER_CSV=1 (with patched)
           the old list1.csv is still served: updating does not delete exports
MOCK_VARIANT=other
           no WP Mailster at all; another plugin exposes a similar CSV export,
           which must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPMAILSTER_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
LEFTOVER = os.environ.get("WPMAILSTER_LEFTOVER_CSV", "") == "1"
VERSION = "1.8.16.0" if MODE == "vuln" else "1.8.17.0"
DIRS = ["", "/wordpress", "/blog", "/wp"]
CSV = ("John Doe;john.doe@example.com;subscribed via footer\n"
       "Jane Roe;jane.roe@example.org;prefers the weekly digest\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "other":
            if path == "/wp-content/plugins/other-plugin/readme.txt":
                return self._send(200, "=== Other Plugin ===\nStable tag: 9.9.9\n")
            if path == "/wp-content/plugins/other-plugin/view/csv/list1.csv":
                return self._send(200, CSV)
            return self._send(404, "not found")
        for d in DIRS:
            if path == d + "/wp-content/plugins/wp-mailster/readme.txt":
                return self._send(200, "=== WP Mailster ===\nStable tag: %s\n" % VERSION)
            if path in (d + "/wp-content/plugins/wp-mailster/view/csv/list1.csv",
                        d + "/wp-content/plugins/wp-mailster/view/csv/group1.csv"):
                if MODE == "vuln" or LEFTOVER:
                    return self._send(200, CSV)
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
