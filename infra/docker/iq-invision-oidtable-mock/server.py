#!/usr/bin/env python3
"""IQ Invision IQhttp oidtable.cgi command injection mock.

Pure simulation (no subprocess, no file I/O). Every reply carries "Server: IQhttp" except in
`other` mode.

IQHTTP_MODE
  vuln     /oidtable.cgi?grep='$IFS/etc/privpasswd;' returns a root account line.
  patched  the grep value is treated as a plain search string (no account line).
  other    a different web server (Server: Apache) that happens to answer the same URL with an
           account line: the Server gate must keep the feed quiet.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IQHTTP_MODE", "patched")
PASSWD = "root:$1$abcdefgh$XyZ0123456789abcdefgh/:0:0:root:/:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache" if MODE == "other" else "IQhttp"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if path.startswith("/oidtable.cgi?grep="):
            val = path[len("/oidtable.cgi?grep="):]
            injected = val.startswith("'$IFS/etc/privpasswd;'")
            if injected and MODE in ("vuln", "other"):
                self._send(200, PASSWD)
            else:
                self._send(200, "no matching oid\n")
        elif path == "/":
            self._send(200, "IQ camera")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
