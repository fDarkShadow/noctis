#!/usr/bin/env python3
"""FoxWeb mock — foxweb.dll (ISAPI) / foxweb.exe (CGI) gateway (CVE-2003-0762).

FOXWEB_MODE:
  vuln      /scripts/foxweb.dll (the advisory's ISAPI location) answers HTTP 200
            with the gateway's page for a request carrying no program in
            PATH_INFO; any other name in /scripts is a 404.
  cgi       only the CGI /cgi-bin/foxweb.exe is installed (200); any other
            name is a 404.
  download  /scripts/foxweb.dll is only served as a file (no execute
            permission): HTTP 200, application/octet-stream, "MZ" body — the
            feed must not report it.
  catchall  neither program is installed, but every path answers HTTP 200
            with a page that echoes the requested URL (soft-404) — proves the
            random sibling control suppresses the finding.
  patched   gateway removed: plain 404 everywhere.

The overflow (a PATH_INFO over 3000 bytes) is deliberately not implemented:
the feed never sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("FOXWEB_MODE", "patched")

GATEWAY = (
    "<HTML><HEAD><TITLE>FoxWeb</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<H2>FoxWeb Error</H2>\n"
    "<P>No program was specified in the URL.</P>\n"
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
        path = self.path.partition("?")[0]
        if MODE == "vuln" and path == "/scripts/foxweb.dll":
            self._send(200, GATEWAY)
        elif MODE == "cgi" and path == "/cgi-bin/foxweb.exe":
            self._send(200, GATEWAY)
        elif MODE == "download" and path == "/scripts/foxweb.dll":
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
