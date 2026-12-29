#!/usr/bin/env python3
"""Mock of ClinCapture EDC (CVE-2025-65270): the unauthenticated password request page.

CC_MODE: vuln (user name echoed raw) or patched (escaped). CC_ACTION: action that re-displays the
submitted values (default submit). CC_PREFIX: context path (default /edc). CC_VARIANT: echo (another
application that echoes the name raw)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CC_MODE", "patched")
ACTION = os.environ.get("CC_ACTION", "submit")
PREFIX = os.environ.get("CC_PREFIX", "/edc")
VARIANT = os.environ.get("CC_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        name = query.get("name", [""])[0] if query.get("action") == [ACTION] else ""
        if VARIANT == "echo":
            return self._send(200, '<input name="name" value="%s">' % name)
        if url.path != PREFIX + "/RequestPassword":
            return self._send(404, "Not found")
        if MODE != "vuln":
            name = html.escape(name)
        self._send(200, '<!DOCTYPE html><title>ClinCapture</title><form action="RequestPassword" method="post">'
                   '<input type="hidden" name="action" value="confirm">'
                   '<input type="text" name="name" value="%s" class="formfieldXL">'
                   '<input type="text" name="passwdChallengeAnswer" value=""></form>'
                   '<a href="http://www.clincapture.com/">ClinCapture</a>' % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
