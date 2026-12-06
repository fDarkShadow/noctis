#!/usr/bin/env python3
"""PDGSoft PDG Shopping Cart mock — redirect.exe / changepw.exe (CVE-2000-0401).

PDG_MODE:
  vuln      /cgi-bin/changepw.exe answers HTTP 200 with the change-password
            form; any other name in /cgi-bin is a 404.
  redirect  only /PDG_Cart/redirect.exe is installed: it answers a 302 to the
            store front (what the program does when called without a target);
            any other name is a 404.
  catchall  neither program is installed, but every path answers HTTP 200
            with a page that echoes the requested URL (soft-404) — proves the
            random sibling control suppresses the finding.
  patched   programs removed: plain 404 everywhere.

The overflow (an overly long query string) is deliberately not implemented:
the feed never sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PDG_MODE", "patched")

FORM = (
    "<HTML><HEAD><TITLE>PDG Shopping Cart - Change Password</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<FORM ACTION=\"/cgi-bin/changepw.exe\" METHOD=\"POST\">\n"
    "User name: <INPUT TYPE=\"text\" NAME=\"username\"><BR>\n"
    "Old password: <INPUT TYPE=\"password\" NAME=\"oldpw\"><BR>\n"
    "New password: <INPUT TYPE=\"password\" NAME=\"newpw\"><BR>\n"
    "<INPUT TYPE=\"submit\" VALUE=\"Change\">\n"
    "</FORM></BODY></HTML>\n"
)


def not_found(path):
    return (
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY>\n"
        "<H1>Not Found</H1>\nThe requested URL %s was not found on this server.<P>\n"
        "</BODY></HTML>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/4.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "vuln" and path == "/cgi-bin/changepw.exe":
            self._send(200, FORM)
        elif MODE == "redirect" and path == "/PDG_Cart/redirect.exe":
            self._send(302, "<HTML><BODY>Object moved</BODY></HTML>\n",
                       headers={"Location": "/PDG_Cart/shopper.html"})
        elif MODE == "catchall":
            self._send(200, "<HTML><BODY>Page %s</BODY></HTML>\n" % path)
        else:
            self._send(404, not_found(path))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
