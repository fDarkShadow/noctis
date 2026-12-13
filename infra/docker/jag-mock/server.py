#!/usr/bin/env python3
"""Mock of JAG (Just Another Guestbook) <= 1.14 (CVE-2010-0665).

Vuln mode: /database.sql (the shipped schema) is served to anyone.
Patched mode: the schema file is not reachable.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JAG_MODE", "patched") == "vuln"
SCHEMA = "CREATE TABLE guestbook (\n  id int(11) NOT NULL auto_increment,\n  name varchar(64),\n  message text,\n  PRIMARY KEY (id)\n);\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE and self.path.split("?")[0] == "/database.sql":
            self._send(200, SCHEMA, "application/octet-stream")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
