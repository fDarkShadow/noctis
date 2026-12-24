#!/usr/bin/env python3
"""Caucho Resin resin-doc jndi-appconfig inputFile file read mock (no file I/O).

RDI_MODE
  vuln      the tutorial servlet returns /etc/passwd for that file (absolute or relative)
  windows   the tutorial servlet (old /resin-doc/examples/ mount) returns win.ini
  patched   resin-doc is not deployed: 404
  catchall  every address returns a passwd line (the absent-file control must suppress the finding)
  otherweb  the same vulnerable answers from a server that is not Resin (product gate)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("RDI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"

class Handler(BaseHTTPRequestHandler):
    server_version = "Resin/3.1.9"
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
        parts = urlsplit(self.path)
        f = parse_qs(parts.query).get("inputFile", [""])[0]
        if MODE == "catchall":
            return self._send(200, PASSWD, "text/plain")
        if MODE in ("vuln", "otherweb") and parts.path == "/resin-doc/resource/tutorial/jndi-appconfig/test":
            if f.endswith("/etc/passwd"):
                return self._send(200, PASSWD, "text/plain")
            return self._send(500, "java.io.FileNotFoundException")
        if MODE == "windows" and parts.path == "/resin-doc/examples/jndi-appconfig/test":
            if f == "C:/Windows/win.ini":
                return self._send(200, WININI, "text/plain")
            return self._send(500, "java.io.FileNotFoundException")
        self._send(404, "Not found")

    def version_string(self):
        return "Apache" if MODE == "otherweb" else self.server_version


if __name__ == "__main__":
    serve(Handler, HTTPServer)
