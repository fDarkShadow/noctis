#!/usr/bin/env python3
"""Joomla! AJAX Shoutbox getshouts jal_lastID UNION SQL injection mock (no CVE).

SHOUT_MODE
  vuln     jal_lastID is pasted into a query; `union select concat(0x<hex>),...` prints the decoded text
  patched  jal_lastID is cast to an integer, nothing injectable
  echo     catch-all: prints the whole URL in every page, evaluates nothing
SHOUT_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SHOUT_MODE", "patched")
DIR = os.environ.get("SHOUT_DIR", "").rstrip("/")
UNION = re.compile(r"union\s+select\s+concat\(0x([0-9a-fA-F]+)\)", re.I)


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
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>" + html.escape(unquote(self.path)) + "</html>")
        if u.path != (DIR or "") + "/":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("mode", [""])[0] != "getshouts":
            return self._send(200, "<html>Joomla!</html>")
        last = q.get("jal_lastID", [""])[0]
        text = "No new shouts"
        if MODE == "vuln":
            m = UNION.search(last)
            if m:
                text = bytes.fromhex(m.group(1)).decode("latin-1")
        self._send(200, "<html><div class=\"shout\">%s</div></html>" % html.escape(text))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
