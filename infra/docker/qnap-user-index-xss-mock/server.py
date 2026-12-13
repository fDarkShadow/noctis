#!/usr/bin/env python3
"""QNAP Turbo NAS user_index.cgi sid reflected XSS mock.

QNAPX_MODE:
  vuln     /user_index.cgi writes the sid parameter into a JavaScript string unescaped
  patched  the sid value is HTML/JS-escaped
  echo     honeypot: every .cgi path returns a QNAP-looking page reflecting its sid
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("QNAPX_MODE", "patched")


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
    def _page(sid):
        return ('<html><head><title>QNAP Turbo NAS</title></head><body><script>'
                'var sid = "%s"; init(sid);</script><p>QNAP Turbo NAS</p></body></html>' % sid)

    def do_GET(self):
        u = urlsplit(self.path)
        sid = dict(parse_qsl(u.query, keep_blank_values=True)).get("sid", "")
        if MODE == "echo" and u.path.endswith(".cgi"):
            return self._send(200, self._page(sid))
        if u.path != "/user_index.cgi":
            return self._send(404, "Not found")
        self._send(200, self._page(sid if MODE == "vuln" else html.escape(sid, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
