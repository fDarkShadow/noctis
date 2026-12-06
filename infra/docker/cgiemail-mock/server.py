#!/usr/bin/env python3
"""MIT cgiemail cgicso mock (CVE-2002-1652).

CGICSO_MODE:
  vuln       — /cgi-bin/cgicso from a build that takes the CSO server from the
               "fingerhost" form field: a query without it fails with
               "400 Required field missing: fingerhost".
  vuln_16    — /cgi-bin/cgicso of cgiemail 1.6 (built-in CSO server): the
               lookup of mitdir.mit.edu fails and the error page quotes the
               query ("500 Could not finger <query>@mitdir.mit.edu").
  patched    — cgicso removed (no fixed release exists): every path is a 404
               page that reflects the request line, so a reflector cannot
               pass for cgicso.

Error pages follow cgi_output_failure() of cgiemail 1.6 (cgi.c).
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CGICSO_MODE", "patched")


def failure_page(errmsg, msg, version):
    return (
        "<HEAD><TITLE>Error</TITLE></HEAD>\n"
        f"<BODY><H1>Error</H1>{msg}<P>\n"
        "<BLOCKQUOTE><STRONG><SAMP>\n"
        f"{errmsg}\n"
        "</SAMP></STRONG><P>\n"
        "</BLOCKQUOTE>\n"
        "<P><EM>cgiemail \n"
        f"{version}\n"
        "</EM></BODY>\n"
    )


class Handler(BaseHTTPRequestHandler):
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
        url = urlsplit(self.path)
        if url.path == "/cgi-bin/cgicso" and MODE in ("vuln", "vuln_16"):
            query = parse_qs(url.query).get("query", [""])[0]
            if MODE == "vuln":
                errmsg = "400 Required field missing: fingerhost"
                self._send(400, failure_page(errmsg, "Request was not processed due to an error.", "1.4"))
            else:
                errmsg = f"500 Could not finger {query}@mitdir.mit.edu"
                self._send(500, failure_page(errmsg, "Request was not processed due to an error.", "1.6"))
            return
        # Patched / any other path: a 404 that echoes the request line.
        self._send(404, f"<html><body>Not found: {escape(self.requestline)}</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
