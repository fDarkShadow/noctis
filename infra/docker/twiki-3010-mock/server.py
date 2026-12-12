#!/usr/bin/env python3
"""TWiki Jump newtopic parameter XSS mock (CVE-2011-3010).

TWIKI_MODE:
  vuln     <dir>/view/Main/Jump?create=on&newtopic=... prints newtopic raw in the new-topic page
  patched  newtopic is HTML-encoded
  echo     catch-all: every path prints newtopic raw
TWIKI_DIR: script directory, default "/twiki/bin"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TWIKI_MODE", "patched")
DIR = os.environ.get("TWIKI_DIR", "/twiki/bin")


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

    def _page(self, topic):
        if MODE != "vuln" and MODE != "echo":
            topic = html.escape(topic)
        return ('<html><head><title>TWiki - Create new topic</title><style>.t{}</style></head><body>'
                '<script>var t="x";</script><form><input name="topic" value=\'%s\' /></form>'
                '<p>This site is powered by TWiki</p></body></html>' % topic)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        topic = q.get("newtopic", [""])[0]
        if MODE == "echo":
            self._send(200, self._page(topic))
            return
        if parts.path != DIR + "/view/Main/Jump":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, self._page(topic))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
