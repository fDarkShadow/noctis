#!/usr/bin/env python3
"""Tiki Wiki CMS Groupware tiki-edit_wiki_section.php type reflected XSS mock.

TIKI_TYPE_XSS_MODE:
  vuln     tiki-edit_wiki_section.php reflects type unescaped (root, /tiki, /tikiwiki)
  patched  type is HTML-escaped
  echo     honeypot: every path returns a page reflecting type
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TIKI_TYPE_XSS_MODE", "patched")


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

    @staticmethod
    def _page(q):
        return ('<html><body><form><input name="type" value="%s"></form>'
                '<p>Wiki</p></body></html>' % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("type", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        p = u.path
        for b in ("/tiki", "/tikiwiki"):
            if p.startswith(b + "/"):
                p = p[len(b):]
        if p != "/tiki-edit_wiki_section.php":
            return self._send(404, "Not found")
        self._send(200, self._page(q if MODE == "vuln" else html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
