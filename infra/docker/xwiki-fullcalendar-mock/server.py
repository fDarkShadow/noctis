#!/usr/bin/env python3
"""XWiki Full Calendar JSONService. Modes: vuln, patched (empty list), echo (reflects the query)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("FULLCAL_MODE", "patched")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")


class XWiki(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, '<html data-xwiki-form-token="Tok123">' + unquote(self.path) + "</html>")
        elif url.path == "/xwiki/bin/login/XWiki/XWikiLogin":
            self._send(200, '<html data-xwiki-reference="XWiki.XWikiLogin" data-xwiki-form-token="Tok123"></html>')
        elif url.path == "/xwiki/bin/get/Calendar/JSONService":
            q = parse_qs(url.query)
            if q.get("form_token") != ["Tok123"]:
                self._send(403, "")
            elif MODE == "vuln":
                self._send(200, "Failed to execute the [velocity] macro. Cause: [unexpected token: null near line 1, column 163 "
                                "[select doc.fullName from com.xpn.xwiki.doc.XWikiDocument doc where (doc.space = 'x') and (%s)]]" % q["sql"][0][6:])
            else:
                self._send(200, "[]")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(XWiki, HTTPServer)
