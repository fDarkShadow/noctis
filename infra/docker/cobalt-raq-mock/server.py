#!/usr/bin/env python3
"""Sun Cobalt RaQ 4 admin web server mock — SHP overflow.cgi (CVE-2002-1361).

COBALT_MODE:
  vuln      Security Hardening Package installed: GET
            /cgi-bin/.cobalt/overflow/overflow.cgi returns the SHP "overflow"
            settings form; any other name in that directory is a 404.
  catchall  overflow.cgi absent, but every path answers HTTP 200 with a page
            that echoes the requested URL (soft-404) — proves the random
            sibling control suppresses the finding.
  patched   SHP removed (Sun's SHP_REM package): the CGI is gone, plain 404
            that echoes the requested URL.

The POST that writes the config and overflowTestEmail.cgi are deliberately
not implemented: the feed never sends them.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("COBALT_MODE", "patched")
CGI = "/cgi-bin/.cobalt/overflow/overflow.cgi"

FORM = (
    "<HTML><HEAD><TITLE>Security Hardening - Overflow Settings</TITLE></HEAD>\n"
    "<BODY BGCOLOR=\"#FFFFFF\">\n"
    "<FORM ACTION=\"/cgi-bin/.cobalt/overflow/overflow.cgi\" METHOD=\"POST\">\n"
    "<INPUT TYPE=\"hidden\" NAME=\"page\" VALUE=\"overflow\">\n"
    "<INPUT TYPE=\"checkbox\" NAME=\"enabled\" VALUE=\"1\"> Enable overflow alerts<BR>\n"
    "Alert e-mail: <INPUT TYPE=\"text\" NAME=\"email\" VALUE=\"admin@localhost\"><BR>\n"
    "<INPUT TYPE=\"submit\" VALUE=\"Save\">\n"
    "</FORM></BODY></HTML>\n"
)


def not_found(path):
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY>\n"
        "<H1>Not Found</H1>\nThe requested URL %s was not found on this server.<P>\n"
        "</BODY></HTML>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.20 (Unix) (Cobalt)"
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
        if MODE == "vuln" and path == CGI:
            self._send(200, FORM)
        elif MODE == "catchall":
            self._send(200, "<HTML><BODY>Page %s</BODY></HTML>\n" % path)
        else:
            self._send(404, not_found(path))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
