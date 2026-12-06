#!/usr/bin/env python3
"""NetDynamics mock — ndcgi.exe CGI gateway (CVE-2001-0922).

NDCGI_MODE:
  vuln      /cgi-bin/ndcgi.exe (the advisory's location) answers HTTP 200
            with an application login page carrying the pre-login session ID
            (hidden SPIDERSESSION and uniqueValue fields); any other name in
            /cgi-bin is a 404.
  redirect  only /ndcgi.exe is installed, at the web root, and redirects
            (302) to its default application's login page.
  download  /cgi-bin/ndcgi.exe is only served as a file (no execute
            permission): HTTP 200, application/octet-stream, "MZ" body — the
            feed must not report it.
  catchall  no gateway, but every path answers HTTP 200 with a page that
            echoes the requested URL (soft-404) — proves the random sibling
            control suppresses the finding.
  patched   gateway removed (no fix was ever released): plain 404 everywhere.

Session replay is deliberately not implemented: the feed never replays one.
"""
import os
import random
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("NDCGI_MODE", "patched")


def login_page(action="/cgi-bin/ndcgi.exe/App/pgLogin"):
    sid = "%d" % random.randint(10**9, 10**10 - 1)
    uniq = "%d" % random.randint(10**12, 10**13 - 1)
    return (
        "<HTML><HEAD><TITLE>Login</TITLE></HEAD>\n"
        "<BODY BGCOLOR=\"#FFFFFF\">\n"
        "<FORM METHOD=\"POST\" ACTION=\"%s\">\n"
        "<INPUT TYPE=\"text\" NAME=\"Login\" VALUE=\"\">\n"
        "<INPUT TYPE=\"password\" NAME=\"Password\" VALUE=\"\">\n"
        "<INPUT TYPE=\"hidden\" NAME=\"SPIDERSESSION\" VALUE=\"%s\">\n"
        "<INPUT TYPE=\"hidden\" NAME=\"uniqueValue\" VALUE=\"%s\">\n"
        "<INPUT TYPE=\"submit\" VALUE=\"Login\">\n"
        "</FORM></BODY></HTML>\n" % (action, sid, uniq)
    )


def not_found(path):
    return (
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY>\n"
        "<H1>Not Found</H1>\nThe requested URL was not found on this server.\n"
        "<!-- %s -->\n</BODY></HTML>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Netscape-Enterprise/3.6"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "vuln" and path == "/cgi-bin/ndcgi.exe":
            self._send(200, login_page())
        elif MODE == "redirect" and path == "/ndcgi.exe":
            self._send(302, "", extra={"Location": "/ndcgi.exe/App/pgLogin"})
        elif MODE == "redirect" and path == "/ndcgi.exe/App/pgLogin":
            self._send(200, login_page("/ndcgi.exe/App/pgLogin"))
        elif MODE == "download" and path == "/cgi-bin/ndcgi.exe":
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
