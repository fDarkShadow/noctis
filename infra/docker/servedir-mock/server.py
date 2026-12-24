#!/usr/bin/env python3
"""servedir request path mock (pure simulation, no file is read).

SERVEDIR_MODE
  vuln       1.0.0: "/%5c" is a missing file, encoded "../" sequences read /etc/passwd.
  patched    1.0.1: "/%5c" lists the root. The traversal reply is a tripwire: a fixed server
             stops on that request, so the test must never send it (a finding fails the host).
  catchall   not servedir: every path returns a passwd file.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SERVEDIR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", server=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PASSWD = "root:x:0:0:root:/root:/bin/bash\n"

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, self.PASSWD, "text/plain")
        elif self.path == "/%5c" and MODE == "patched":
            self._send(200, "<!DOCTYPE html><title>[dir] /srv/site/</title><ul></ul>")
        elif self.path.startswith("/..%2f") and self.path.endswith("etc%2fpasswd"):
            self._send(200, self.PASSWD, "application/octet-stream")
        else:
            name = self.path[1:].replace("%5c", chr(92))
            self._send(404, "The file /srv/site/" + name + " was not found.", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
