#!/usr/bin/env python3
"""Mock of the Movable Type sign-in page (mt.cgi) for the version checks of CVE-2025-25054 / CVE-2026-139968 / CVE-2026-154040."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MT_MODE", "patched")
VERSIONS = {"vuln": "9.3.2", "vuln_mt88": "8.8.8", "patched": "9.3.3", "old_50": "5.07",
            "vuln_84": "8.4.1", "patched_84": "8.4.2", "vuln_80": "8.0.5", "patched_80": "8.0.6"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/mt/mt.cgi":
            self._send(404, "Not found")
        elif MODE == "other":
            self._send(200, '<title>Sign in | My CMS</title><link rel="stylesheet" href="/mt-static/css/mt.css?v=9.3.2">')
        else:
            v = VERSIONS[MODE]
            self._send(200, f'''<!DOCTYPE html>
<html lang="en"><head>
<link rel="stylesheet" href="/mt-static/css/chromeless.css?v={v}">
<title>Sign in | Movable Type</title>
<script src="/mt-static/js/tc.js?v={v}" charset="utf-8"></script>
</head><body class="chromeless"></body></html>''')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
