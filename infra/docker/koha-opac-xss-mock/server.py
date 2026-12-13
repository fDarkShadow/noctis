#!/usr/bin/env python3
"""Koha OPAC opac-review.pl mock — reflected 'biblionumber' parameter.

KOHAOPAC_MODE:
  vuln     — opac-review.pl echoes biblionumber raw.
  patched  — biblionumber is HTML-encoded.
  echo     — not the product: every *.pl echoes any parameter raw (controls must reject).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KOHAOPAC_MODE", "patched")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        path = url.path[len("/cgi-bin/koha"):] if url.path.startswith("/cgi-bin/koha/") else url.path
        if MODE == "echo" and path.endswith(".pl"):
            return self._send(200, "<html><body>%s</body></html>" % "".join(v[0] for v in q.values()))
        if path == "/opac-review.pl":
            val = q.get("biblionumber", [""])[0]
            shown = val if MODE == "vuln" else esc(val)
            return self._send(200, "<html><body><h1>Review of %s</h1></body></html>" % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
