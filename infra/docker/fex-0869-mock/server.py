#!/usr/bin/env python3
"""F*EX fup XSS mock (CVE-2012-0869: id parameter, CVE-2012-1293: to / from parameters).

FEX_MODE:
  vuln     /fup prints the id, to and from parameters unencoded (Server: fexsrv)
  patched  the parameters are HTML-encoded
  echo     honeypot: every path prints every query value unencoded, no fexsrv banner
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("FEX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "fexsrv"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "fexsrv"

    def _send(self, code, body, fex=True):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != "/fup":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        vals = [params.get(k, "") for k in ("id", "to", "from")]
        if MODE != "vuln":
            vals = [html.escape(v) for v in vals]
        self._send(
            200,
            "<html><head><title>F*EX upload</title></head><body><h1>F*EX server</h1>"
            "<form action=\"/fup\"><input name=\"id\" value=\"%s\"><input name=\"to\" value=\"%s\">"
            "<input name=\"from\" value=\"%s\"></form></body></html>" % tuple(vals),
        )

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
