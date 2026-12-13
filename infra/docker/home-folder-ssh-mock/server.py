#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# HOMEF_MODE: vuln (.ssh files served), patched (403), catchall (every path returns the same key-like text)
MODE = os.environ.get("HOMEF_MODE", "patched")
FILES = {
    "/.ssh/id_rsa": "-----BEGIN RSA PRIVATE KEY-----\nMOCKKEYMATERIAL\n-----END RSA PRIVATE KEY-----\n",
    "/.ssh/authorized_keys": "ssh-rsa AAAAB3NzaC1yc2EMOCK user@host\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, FILES["/.ssh/id_rsa"] + FILES["/.ssh/authorized_keys"])
        if p in FILES:
            return self._send(200, FILES[p]) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
