#!/usr/bin/env python3
"""Mock for moziloCMS 1.11 index.php search action (CVE-2009-1367).

The real index.php runs the query through htmlentities() (cleanInput) and then
html_entity_decode()s it again when it prints the "Search results for ..."
heading, so markup in the query comes back live.

Modes (MOZILO_MODE):
  vuln     1.11: heading written with html_entity_decode(query).
  echo     1.11 look-alike behind a reflector: heading raw AND every other
           path also echoes the query (TN: witness).
  patched  heading keeps the HTML-encoded query.
MOZILO_DIR (default ""): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOZILO_MODE", "patched")
BASE = os.environ.get("MOZILO_DIR", "").rstrip("/")
FOOTER = ('<div id="footer"><a href="http://cms.mozilo.de/" target="_blank" '
          'id="cmsinfolink" title="Link">moziloCMS 1.11</a></div></body></html>\n')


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            head = "<html><head><title>Website</title></head><body>"
            if q.get("action", [""])[0] == "search":
                term = q.get("query", [""])[0]
                cleaned = html.escape(term)  # cleanInput(): htmlentities
                shown = html.unescape(cleaned) if MODE in ("vuln", "echo") else cleaned
                body = head + '<h1>Search results for "%s"</h1>' % shown
            else:
                body = head + "<h1>Welcome</h1>"
            self._send(200, body + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
