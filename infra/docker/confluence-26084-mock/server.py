#!/usr/bin/env python3
"""Confluence CVE-2021-26084 mock.

CONFLUENCE_26084_MODE:
  vuln    — the queryString of doenterpagevariables / createpage-entervariables is
            evaluated like OGNL: a `\\u0027+#{A*B}+\\u0027` breakout renders the map
            literal as `{<A*B>=null}` inside the hidden input (real Confluence shape).
  patched — the queryString is rendered as a plain string (HTML-escaped), no OGNL.
  echo    — every request answers 200 and echoes the raw request (true negative:
            honeypots / debug pages that quote the request must not match).
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CONFLUENCE_26084_MODE", "patched")
SINKS = ("/pages/doenterpagevariables.action", "/pages/createpage-entervariables.action")
# ' + #{A*B} + ' — the OGNL breakout, after form decoding
BREAKOUT = re.compile(r"^(.*?)\\u0027\s*\+\s*#\{\s*(\d+)\s*\*\s*(\d+)\s*\}\s*\+\s*\\u0027(.*)$", re.S)

PAGE = """<html><head><title>Create Page - Confluence</title>
<meta name="ajs-version-number" content="7.4.10"></head><body>
<form name="createpageform" method="POST" action="/pages/docreatepage.action">
<input type="hidden" name="queryString" value="{qs}">
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def _echo(self, body=b""):
        raw = (self.requestline + "\r\n" + str(self.headers) + "\r\n").encode("latin-1", "replace") + body
        txt = raw.decode("latin-1")
        out = "<html><body><pre>" + txt + "</pre>\n" + urllib.parse.unquote_plus(txt) + "</body></html>"
        self._send(200, out, "text/html")

    def _sink(self, body):
        path = urllib.parse.urlsplit(self.path).path
        for ctx in ("", "/confluence", "/wiki"):
            if path in (ctx + s for s in SINKS):
                break
        else:
            return self._send(404, "Not found")
        qs = urllib.parse.parse_qs(body.decode("latin-1"), keep_blank_values=True).get("queryString", [""])[0]
        if MODE == "vuln":
            m = BREAKOUT.match(qs)
            if m:
                product = int(m.group(2)) * int(m.group(3))
                qs = "%s{%d=null}%s" % (m.group(1), product, m.group(4))
        self._send(200, PAGE.format(qs=html.escape(qs, quote=True)), "text/html;charset=UTF-8")

    def do_GET(self):
        if MODE == "echo":
            return self._echo()
        self._send(404, "Not found")

    def do_POST(self):
        body = self._read_body()
        if MODE == "echo":
            return self._echo(body)
        self._sink(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
