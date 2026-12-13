#!/usr/bin/env python3
"""Oracle XSQL Servlet XSQLConfig.xml mock — CVE-2002-0568.

XSQLCFG_MODE:
  vuln     /xsql/lib/XSQLConfig.xml (and the servlet-mapped form) serve the configuration file
  patched  the file is not published (404)
  echo     catch-all honeypot: every path under /xsql/ or /servlet/ returns the warning text
XSQLCFG_PREFIX: /xsql/lib (default) or /servlet/oracle.xml.xsql.XSQLServlet/xsql/lib
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XSQLCFG_MODE", "patched")
PREFIX = os.environ.get("XSQLCFG_PREFIX", "/xsql/lib").rstrip("/")

TIP = ("On a PRODUCTION system, under no circumstances should this configuration file reside "
       "in a directory that is browsable through the virtual path of your web server.")
CONFIG = ("<?xml version=\"1.0\"?>\n<!--\n  XSQL Configuration File\n\n  " + TIP + "\n-->\n"
          "<XSQLConfig>\n  <processor>\n    <reloadparsedconn>yes</reloadparsedconn>\n"
          "  </processor>\n</XSQLConfig>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Oracle9iAS/9.0.2 Oracle HTTP Server")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" and (path.startswith("/xsql/") or path.startswith("/servlet/")):
            return self._send(200, "<html><body><!-- " + TIP + " --></body></html>")
        if MODE == "vuln" and path == PREFIX + "/XSQLConfig.xml":
            return self._send(200, CONFIG, "text/xml")
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
