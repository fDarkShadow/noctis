#!/usr/bin/env python3
"""Email Subscribers mock for CVE-2024-2876.

ES2876_MODE:
  vuln       admin-ajax.php runs the injected count (page total 1337); readme 5.7.14
  patched    admin-ajax.php answers 403 "link expired"; readme 5.7.15
  blocked    a firewall answers 403 to the probe; readme 5.7.14 (version-only finding)
  other      another plugin's readme and a bare "0" from admin-ajax.php (must stay clean)
  echo       every reply repeats the request line (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ES2876_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<html><body>You asked for " + self.path + "</body></html>")
        url = urlsplit(self.path)
        if url.path == "/wp-admin/admin-ajax.php":
            field = parse_qs(url.query).get("advanced_filter[conditions][0][0][field]", [""])[0]
            if MODE == "vuln" and "UNION SELECT 191*7*200" in field:
                return self._send(200, '{"success":false,"data":{"paged":2,"start_page":1,"total_pages":1337,'
                                       '"completed":false,"errortype":false,"message":null,"bulk_action":"noctis"}}',
                                  "application/json")
            if MODE in ("patched", "blocked"):
                return self._send(403, "The link you followed has expired.")
            return self._send(400, "0")
        if url.path == "/wp-content/plugins/email-subscribers/readme.txt":
            version = "5.7.15" if MODE == "patched" else "5.7.14"
            name = "Some Other Plugin" if MODE == "other" else "Email Subscribers by Icegram Express"
            return self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n"
                              % (name, version, version), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
