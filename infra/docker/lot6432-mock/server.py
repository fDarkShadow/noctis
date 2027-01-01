#!/usr/bin/env python3
"""Shared mock for the lot 6432 feeds (LOT6432_PRODUCT selects the product)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6432_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6432_PRODUCT", "")
OTHER = os.environ.get("LOT6432_VARIANT", "") == "other"


def readme(name, version):
    return f"=== {name} ===\nRequires at least: 5.0\nStable tag: {version}\n"


FILES = {
    "6storage": ("/wp-content/plugins/6storage-rentals/readme.txt",
                 lambda: readme("6Storage Rentals", "2.31.0" if VULN else "2.32.0")),
    "hrm": ("/wp-content/plugins/hr-management-lite/readme.txt",
            lambda: readme("HR Management Lite", "3.7" if VULN else "3.8")),
    "kerge": ("/wp-content/themes/kerge/style.css",
              lambda: "/*\nTheme Name: Kerge\nVersion: %s\n*/\n" % ("4.1.3" if VULN else "4.1.4")),
}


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
        path = urlsplit(self.path).path
        if PRODUCT in FILES:
            wanted, body = FILES[PRODUCT]
            if path == wanted:
                # "other": another product answering on the same path with a well-formed header
                text = body()
                if OTHER:
                    text = "/*\nTheme Name: Another Theme\nVersion: 1.0\n*/\n" if wanted.endswith(".css") \
                        else readme("Another Product", "1.0")
                self._send(200, text)
                return
        prefix = "/api/v1/db/auth/password/reset/"
        if PRODUCT == "nocodb" and path.startswith(prefix):
            token = unquote(path[len(prefix):])
            title = "Another App" if OTHER else "NocoDB - Reset Password"
            # "other" echoes the token raw: only the title gate keeps it clean
            shown = token if (VULN or OTHER) else html.escape(token)
            self._send(200, f'<html><head><title>{title}</title></head><body><script>\n'
                            f'var app = {{ token: "{shown}" }};\n</script></body></html>\n', "text/html; charset=utf-8")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
