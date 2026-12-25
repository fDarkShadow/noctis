#!/usr/bin/env python3
"""Ultimate Addons for Contact Form 7: CVE-2023-47693 (unauthenticated CSV export).

MODE: vuln (3.2.6, export on init) | patched (3.2.7) | module-off (3.2.6, Database module
disabled: version only) | catchall (every page answers as a download)."""
import os
from datetime import date
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("UACF7_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        download = [("Content-Description", "File Transfer"),
                    ("Content-Disposition", "attachment;filename=-%s.csv" % date.today().isoformat())]
        if MODE == "catchall":
            return self._send(200, "", "application/download", download)
        if url.path == "/wp-content/plugins/ultimate-addons-for-contact-form-7/readme.txt":
            version = "3.2.7" if MODE == "patched" else "3.2.6"
            return self._send(200, "=== Ultimate Addons for Contact Form 7 ===\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/":
            if MODE == "vuln" and query.get("csv") == ["true"] and query.get("form_id"):
                return self._send(200, "", "application/download", download)
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
