#!/usr/bin/env python3
"""MCMS search page mock (CVE-2025-60837).

GET /mcms/search.do   search page, content_title written into value="..."

MCMS_MODE
  vuln     quotes get a backslash, < > ( ' are replaced, the double quote stays (MCMS 6.0.1)
  patched  content_title is HTML-encoded
  echo     honeypot: every path writes the raw value into an input, without the MCMS search form
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MCMS_MODE", "patched")


def mcms_filter(value):
    value = re.sub(r"""(['"\\])""", r"\\\1", value)
    return value.replace("<", "&lt;").replace(">", "&gt;").replace("(", "&#40;").replace("'", "&#39;")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = (parse_qs(url.query).get("content_title") or [""])[0]
        if MODE == "echo":
            return self._send(200, '<html><body><input type="text" value="%s"></body></html>' % value)
        if url.path != "/mcms/search.do":
            return self._send(404, "Not found")
        value = mcms_filter(value) if MODE == "vuln" else html.escape(value)
        self._send(200, '<html><body><form name="formsearch" action="/mcms/search.do" method="post">'
                        '<input type="submit" class="bnts" value="%s"></form></body></html>' % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
