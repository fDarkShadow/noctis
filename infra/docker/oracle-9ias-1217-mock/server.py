#!/usr/bin/env python3
"""Oracle 9iAS mod_plsql mock — directory traversal to plsql.conf (CVE-2001-1217).

PLSQL_MODE:
  vuln      the double-encoded "..%5c" step in a /pls/<dad>/admin_/help/ request
            reaches the Apache configuration directory and returns the real file
            named after it; plsql.conf is served, any other name is a 404.
  patched   every such request is a 404.
  catchall  honeypot: EVERY path answers 200 with the plsql.conf content — the
            feed's random-name control must keep it clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PLSQL_MODE", "patched")

PLSQL_CONF = """#
# Directives added for mod-plsql
#
LoadModule plsql_module libexec/libplsql.so
<IfModule mod_plsql.c>
  <Location /pls/sample>
    SetHandler pls_handler
    Order deny,allow
    Allow from all
    PlsqlDatabaseUsername sample
    PlsqlDatabasePassword sample
    PlsqlDatabaseConnectString ORCL
    PlsqlAuthenticationMode Basic
  </Location>
</IfModule>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Oracle HTTP Server Powered by Apache/1.3.19 (Unix) mod_plsql/3.0.9.8.3b"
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
        # self.path is the raw request target: "%255c" is still double-encoded.
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, PLSQL_CONF, "text/plain")
        elif (MODE == "vuln" and path.startswith("/pls/")
              and "/admin_/help/..%255c" in path
              and path.endswith("%255cplsql.conf")):
            self._send(200, PLSQL_CONF, "text/plain")
        else:
            self._send(404, "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY><H1>Not Found</H1>"
                       "The requested URL was not found on this server.</BODY></HTML>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
