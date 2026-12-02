#!/usr/bin/env python3
"""Shareaza P2P client — built-in HTTP upload server (port 6346).

Shareaza answers every HTTP request on its Gnutella/G2 port through
CUploadTransferHTTP::SendDefaultHeaders(), which writes
`Server: <CLIENT_NAME> <a.b.c.d>` (theApp.m_sSmartAgent, Shareaza.cpp) and a
`Remote-IP:` header. A plain GET / (no Accept: of a browse format) gets the
IDR_HTML_ABOUT page.

  SHAREAZA_MODE=vuln     -> Shareaza 2.3.0.0 (last release before the 2.3.1.0 fix)
  SHAREAZA_MODE=patched  -> Shareaza 2.3.1.0 (first fixed release)
  SHAREAZA_VERSION=x.y.z.w overrides the advertised version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SHAREAZA_MODE", "patched") == "vuln"
VERSION = os.environ.get("SHAREAZA_VERSION") or ("2.3.0.0" if VULN_MODE else "2.3.1.0")

ABOUT = (
    "<html><head><title>Shareaza</title></head><body>"
    "<h1>Shareaza</h1><p>This is a Shareaza peer-to-peer client. "
    "Visit shareaza.sourceforge.net for more information.</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Shareaza " + VERSION

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Remote-IP", self.client_address[0])
        self.send_header("Connection", "close")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path in ("/", "/gnutella/browse/v1"):
            self._send(200, ABOUT)
        else:
            self._send(404, "<html><body><h1>File Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
