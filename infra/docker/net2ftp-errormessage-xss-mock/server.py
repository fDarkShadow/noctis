#!/usr/bin/env python3
"""net2ftp /net2ftp/index.php?state=login_small&errormessage=<value> reflected XSS mock.

N2F_MODE:
  vuln     the errormessage parameter is printed unescaped
  patched  the errormessage parameter is HTML-escaped
  echo     honeypot: every .php path under /net2ftp reflects errormessage
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("N2F_MODE", "patched")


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
    def _page(msg):
        return ("<html><head><title>net2ftp - a web based FTP client</title></head><body>"
                "<div id=\"login\">Login to the FTP server</div><div class=\"error\">%s</div></body></html>" % msg)

    def do_GET(self):
        p = urlsplit(self.path)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        msg = q.get("errormessage", "") if q.get("state") == "login_small" else ""
        if MODE == "echo" and p.path.startswith("/net2ftp/") and p.path.endswith(".php"):
            return self._send(200, self._page(q.get("errormessage", "")))
        if p.path != "/net2ftp/index.php":
            return self._send(404, "Not found")
        self._send(200, self._page(msg if MODE == "vuln" else html.escape(msg, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
