#!/usr/bin/env python3
"""MediaWiki ExpandTemplates mock — CVE-2014-9276 / CVE-2014-9478.

MEDIAWIKI_MODE:
  vuln       POST /w/index.php/Special:ExpandTemplates prints the input back unescaped.
  patched    same page, the input is HTML-escaped.
  static     the page always prints <script>alert(document.cookie)</script>.
  reflector  not MediaWiki: the raw request body is echoed back.
MediaWiki is served under /w; Special:Version lists ExpandTemplates.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MEDIAWIKI_MODE", "patched")
BASE = "/w/index.php/Special:"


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
        if self.path == BASE + "Version":
            return self._send(200, "<html><body><table><tr><td><a>ExpandTemplates</a></td></tr></table></body></html>")
        self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if MODE == "reflector":
            return self._send(200, "<html><body>%s</body></html>" % raw)
        if self.path != BASE + "ExpandTemplates":
            return self._send(404, "Not Found")
        text = parse_qs(raw).get("input", [""])[0]
        if MODE == "static":
            text = "<html><script>alert(document.cookie)</script></html>"
        out = html.escape(text) if MODE == "patched" else text
        self._send(200, "<html><body><h1>Expand templates</h1><div class=\"result\">%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
