#!/usr/bin/env python3
"""Trend Micro InterScan eManager mock — register.dll ISAPI CGI (CVE-2001-0958).

EMANAGER_MODE:
  vuln      /eManager/Email%20Management/register.dll answers HTTP 200 with
            the registration page; any other name there is a 404.
  interscan register.dll installed under /interscan/cgi-bin instead (200).
  download  /eManager/Email%20Management/register.dll is only served as a file
            (no execute permission): HTTP 200, application/octet-stream, "MZ"
            body — the feed must not report it.
  catchall  register.dll is not installed, but every path answers HTTP 200
            with a page that echoes the requested URL (soft-404) — proves the
            random sibling control suppresses the finding.
  patched   eManager removed: plain IIS 404 everywhere.

The overflow (overlong arguments) is deliberately not implemented: the feed
never sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("EMANAGER_MODE", "patched")

REGISTER = (
    "<HTML><HEAD><TITLE>eManager Registration</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<H2>Trend Micro eManager</H2>\n"
    "<FORM METHOD=POST ACTION=\"register.dll\">\n"
    "Serial number: <INPUT NAME=\"SerialNo\" SIZE=30>\n"
    "<INPUT TYPE=SUBMIT VALUE=\"Register\">\n"
    "</FORM></BODY></HTML>\n"
)

EMAIL_DIR = "/eManager/Email%20Management"


def not_found(path):
    return (
        "<html><head><title>The page cannot be found</title></head><body>\n"
        "<h2>The page cannot be found</h2>\n"
        "<p>HTTP 404 - File not found<br>Internet Information Services</p>\n"
        "<!-- %s -->\n</body></html>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/4.0"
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
        if MODE == "vuln" and path == EMAIL_DIR + "/register.dll":
            self._send(200, REGISTER)
        elif MODE == "interscan" and path == "/interscan/cgi-bin/register.dll":
            self._send(200, REGISTER)
        elif MODE == "download" and path == EMAIL_DIR + "/register.dll":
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
