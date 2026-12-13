#!/usr/bin/env python3
"""WordPress BuddyStream ShareBox.php content XSS mock.

BUDDYSTREAM_MODE:
  vuln     ShareBox.php?content=<value> echoes the value unencoded
  patched  the value is HTML-encoded
  echo     honeypot: the first query parameter, whatever its name, is echoed unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BUDDYSTREAM_MODE", "patched")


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
        if u.path != "/wp-content/plugins/buddystream/extensions/default/templates/ShareBox.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if MODE == "echo":
            val = next(iter(q.values()), [""])[0]
        else:
            val = q.get("content", [""])[0]
            if MODE != "vuln":
                val = html.escape(val)
        return self._send(200, "<html><body><h1>ShareBox</h1><input value=\"%s\"></body></html>" % val)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
