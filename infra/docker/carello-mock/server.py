#!/usr/bin/env python3
"""Carello E-Commerce mock — Carello.dll ISAPI extension (CVE-2001-0614,
CVE-2002-0683).

CARELLO_MODE:
  vuln      /scripts/Carello/Carello.dll (the advisories' install path)
            answers HTTP 200 with the cart's page; any other name is a 404.
  root      only /Carello.dll (web root, a reference-check location) is
            installed (200); any other name is a 404.
  download  /scripts/Carello/Carello.dll is only served as a file (no execute
            permission): HTTP 200, application/octet-stream, "MZ" body — the
            feed must not report it.
  catchall  Carello is not installed, but every path answers HTTP 200 with a
            page that echoes the requested URL (soft-404) — proves the random
            sibling control suppresses the finding.
  patched   Carello removed: plain 404 everywhere.

VBEXE program execution is deliberately not implemented: the feed never
sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CARELLO_MODE", "patched")

CART = (
    "<HTML><HEAD><TITLE>Carello</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<H2>Carello E-Commerce</H2>\n"
    "<P>Missing CARELLOCODE parameter.</P>\n"
    "</BODY></HTML>\n"
)


def not_found(path):
    return (
        "<html><head><title>The page cannot be found</title></head><body>\n"
        "<h2>The page cannot be found</h2>\n"
        "<p>HTTP 404 - File not found<br>Internet Information Services</p>\n"
        "<!-- %s -->\n</body></html>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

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
        # IIS matches file names case-insensitively.
        path = self.path.partition("?")[0].lower()
        if MODE == "vuln" and path == "/scripts/carello/carello.dll":
            self._send(200, CART)
        elif MODE == "root" and path == "/carello.dll":
            self._send(200, CART)
        elif MODE == "download" and path == "/scripts/carello/carello.dll":
            self._send(200, b"MZ\x90\x00\x03\x00\x00\x00\x04\x00" + b"\x00" * 54,
                       ct="application/octet-stream")
        elif MODE == "catchall":
            self._send(200, "<HTML><BODY>Page %s</BODY></HTML>\n" % path)
        else:
            self._send(404, not_found(path))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
