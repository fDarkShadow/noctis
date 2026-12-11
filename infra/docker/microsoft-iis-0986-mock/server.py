#!/usr/bin/env python3
"""Microsoft Index Server 2.0 mock — SQLQHit.asp sample (CVE-2001-0986).

vuln:    /iissamples/issamples/sqlqhit.asp (any case) with CiScope=webinfo
         answers the Index Server result table (VPATH / PATH / CHARACTERIZATION).
         Every other path is a plain 404.
patched: the sample is removed — 404 everywhere.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("IIS_MODE", "patched") == "vuln"

TABLE = (
    "<html><head><title>Sample SQL Query</title></head><body>"
    "<table border=1><tr><th>VPATH</th><th>PATH</th><th>CHARACTERIZATION</th></tr>"
    "<tr><td>/iissamples/default.htm</td><td>c:\\inetpub\\iissamples\\default.htm</td>"
    "<td>IIS Samples</td></tr></table></body></html>"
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
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        name = u.path.rsplit("/", 1)[-1].lower()
        if VULN_MODE and name == "sqlqhit.asp" and u.path.lower().startswith("/iissamples/issamples/") \
                and q.get("CiScope", [""])[0] == "webinfo":
            self._send(200, TABLE)
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
