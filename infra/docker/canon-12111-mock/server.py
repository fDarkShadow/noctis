#!/usr/bin/env python3
"""Canon PrintMe (EFI) /wt3/mydocs.php path-info XSS mock (CVE-2018-12111).

CANON12111_MODE:
  vuln     the path after mydocs.php is printed unencoded in the EFI license page (needs the
           PHPSESSID issued by the first request)
  patched  the path is HTML-encoded
  echo     honeypot: every path is printed unencoded in a page naming the EFI license
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CANON12111_MODE", "patched")
SESSION = "noctis0canon0sess"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/" % SESSION)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _page(extra):
        return ("<html><body><h1>EFI Printing</h1><h2>>EFI Software End User License Agreement</h2>"
                "<form action=\"%s\"></form></body></html>" % extra)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            return self._send(200, self._page(path), cookie=True)
        if path == "/wt3/mydocs.php":
            return self._send(200, self._page(""), cookie=True)
        if path.startswith("/wt3/mydocs.php/") and SESSION in self.headers.get("Cookie", ""):
            extra = path[len("/wt3/mydocs.php"):]
            if MODE != "vuln":
                extra = html.escape(extra)
            return self._send(200, self._page(extra))
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
