#!/usr/bin/env python3
"""NetWin WebNews mock — Webnews.exe CGI under IIS (CVE-2002-0290).

WEBNEWS_MODE:
  vuln      /scripts/Webnews.exe answers HTTP 200 with the WebNews login page;
            any other name in /scripts is a 404.
  cgi       Webnews.exe installed in /cgi-bin instead (200); any other name is
            a 404.
  download  /scripts/Webnews.exe is only served as a file (no execute
            permission): HTTP 200, application/octet-stream, "MZ" body — the
            feed must not report it.
  catchall  WebNews is not installed, but every path answers HTTP 200 with a
            page that echoes the requested URL (soft-404) — proves the random
            sibling control suppresses the finding.
  patched   Webnews.exe removed: plain 404 everywhere.

The overflow (an overlong "group" parameter) is deliberately not implemented:
the feed never sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WEBNEWS_MODE", "patched")

PAGE = (
    "<HTML><HEAD><TITLE>WebNews</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<H2>WebNews - Login</H2>\n"
    "<FORM METHOD=POST ACTION=\"Webnews.exe\">\n"
    "<INPUT TYPE=hidden NAME=cmd VALUE=login>\n"
    "User: <INPUT NAME=user> Password: <INPUT TYPE=password NAME=pass>\n"
    "<INPUT TYPE=submit VALUE=Login></FORM>\n"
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
        if MODE == "vuln" and path == "/scripts/Webnews.exe":
            self._send(200, PAGE)
        elif MODE == "cgi" and path == "/cgi-bin/Webnews.exe":
            self._send(200, PAGE)
        elif MODE == "download" and path == "/scripts/Webnews.exe":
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
