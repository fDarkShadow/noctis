#!/usr/bin/env python3
"""ASUS RT-/DSL- router error_page.htm flag XSS mock (CVE-2015-1437).

ASUS1437_MODE:
  vuln     the flag value is placed raw inside a JavaScript string of the error page
  patched  quotes and angle brackets of the value are backslash/HTML-escaped
  echo     honeypot without the router markers: every path prints the raw query string
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ASUS1437_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != "/error_page.htm":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        flag = parse_qs(parts.query, keep_blank_values=True).get("flag", [""])[0]
        if MODE != "vuln":
            for ch in ("\\", "'", '"', "<", ">"):
                flag = flag.replace(ch, "\\" + ch)
        self._send(200, "<html><head><script>var reboot_time = 80;\n"
                        "var flag = '%s';\n</script></head><body>Error</body></html>" % flag)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
