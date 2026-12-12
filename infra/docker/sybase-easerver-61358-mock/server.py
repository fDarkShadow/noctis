#!/usr/bin/env python3
"""Sybase EAServer REST testDataTypes XXE mock (BID 61358).

The mock never reads files: it recognises the DOCTYPE entities the feed posts and answers with canned content
for /etc/passwd and /windows/win.ini, as a vulnerable parser would.

SYBASE61358_MODE:
  vuln     Jetty(EAServer/ server header; the entity content is returned in stringValue
  patched  same endpoint, entities are not resolved (empty stringValue)
  echo     returns passwd-like text for every entity, including nonexistent files (control must veto)
  other    like vuln but the Server header is not EAServer
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SYBASE61358_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
ENTITY = re.compile(r'<!ENTITY\s+\w+\s+SYSTEM\s+"file:///([^"]*)"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return self._server

    def _send(self, code, body, server):
        self._server = server
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        server = "Jetty(EAServer/6.3.1)" if MODE != "other" else "Apache"
        if self.path == "/":
            self._send(200, "<html><body>EAServer</body></html>", server)
        else:
            self._send(404, "Not Found", server)

    def do_POST(self):
        server = "Jetty(EAServer/6.3.1)" if MODE != "other" else "Apache"
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("latin-1")
        if self.path != "/rest/public/xml-1.0/testDataTypes":
            self._send(404, "Not Found", server)
            return
        m = ENTITY.search(data)
        content = ""
        if m and MODE in ("vuln", "other"):
            f = m.group(1)
            content = PASSWD if f == "etc/passwd" else WININI if f == "windows/win.ini" else ""
        elif m and MODE == "echo":
            content = PASSWD
        self._send(200, "<testDataTypesResponse><stringValue>%s</stringValue></testDataTypesResponse>" % content, server)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
