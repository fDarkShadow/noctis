#!/usr/bin/env python3
"""Wikid Forum 2.10 mock — CVE-2012-2099 (search field reflected XSS).

WIKIDFORUM_MODE:
  vuln       admin/login.php is the Wikid Forum login page; the search term
             (POST txtsearch) is printed back unescaped in the results page.
  patched    same pages, the term is HTML-escaped.
  static     the results page always prints the fixed string
             </script><script>alert(document.cookie)</script> — a per-scan
             marker is required.
  reflector  not Wikid Forum (no login page): every POST body is echoed raw.
The forum is served under /wikidforum.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("WIKIDFORUM_MODE", "patched")
BASE = "/wikidforum"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "reflector" and urlsplit(self.path).path == BASE + "/admin/login.php":
            self._send(200, '<html><head><title>Wiki - Admin</title></head><body>'
                            '<div class="loginboxmain"><img class="loginimgmain" src="x.png"></div></body></html>')
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        url = urlsplit(self.path)
        if MODE == "reflector":
            return self._send(200, "<html><body>%s</body></html>" % raw)
        if url.path != BASE + "/index.php" or parse_qs(url.query).get("action") != ["search"]:
            return self._send(404, "Not Found")
        term = parse_qs(raw).get("txtsearch", [""])[0]
        if MODE == "patched":
            term = html.escape(term)
        elif MODE == "static":
            term = "x"
        body = ('<html><body><h1>Search</h1><script>var q = \'%s\';</script>'
                % term)
        if MODE == "static":
            body += "<!-- </script><script>alert(document.cookie)</script> -->"
        self._send(200, body + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
