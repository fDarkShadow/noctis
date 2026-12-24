#!/usr/bin/env python3
"""Job Listings: plugin README.txt. Patched mode announces a release outside the affected range."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER", "") == "1"  # another product: nothing may be reported

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class JobListings(Handler):
    def do_GET(self):
        if self.path == "/wp-content/plugins/job-listings/README.txt":
            name = "Another Plugin" if OTHER else "Job Listings"
            version = "0.1.1" if VULN else "0.1.2"
            return self._send(200, "=== %s ===\nPlugin URI: https://nootheme.com/\n\nStable tag: %s\n" % (name, version), "text/plain")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(JobListings, HTTPServer)
