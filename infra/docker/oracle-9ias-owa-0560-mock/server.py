#!/usr/bin/env python3
# Mock for CVE-2002-0560 — Oracle 9iAS OWA_UTIL access via /ows-bin/owa/.
#
# OWA0560_MODE
#   vuln    : OWA_UTIL procedures answer with the PL/SQL Web ToolKit signature,
#             also for the %2e / %5f / %20 / %0a / %08 spellings.
#   patched : the gateway refuses OWA_UTIL (403, no marker).
#   blanket : every /ows-bin/owa/ URL returns the marker text.
#   honeypot: any URL ending ".signature" returns the marker text.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("OWA0560_MODE", "patched")
PREFIX = "/ows-bin/owa/"
PROCS = {"signature", "showsource", "cellsprint", "tableprint", "listprint", "show_query_columns"}
MARKER = "<html><body>This page was produced by the PL/SQL Web ToolKit on Dec 11, 2026 10:00 PM\nDAD name: portal30\n</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Oracle9iAS/9.0.2 Oracle HTTP Server"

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

    def do_GET(self):
        raw = self.path
        if not raw.startswith(PREFIX):
            return self._send(404, "<html><body>Not Found</body></html>")
        name = unquote(raw[len(PREFIX):]).strip(" \n\x08")
        owa_util = name.startswith("owa_util.") and name.split(".", 1)[1] in PROCS
        if MODE == "vuln" and owa_util:
            return self._send(200, MARKER)
        if MODE == "blanket":
            return self._send(200, MARKER)
        if MODE == "honeypot" and name.endswith(".signature"):
            return self._send(200, MARKER)
        if MODE == "patched" and owa_util:
            return self._send(403, "<html><body>Forbidden</body></html>")
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
