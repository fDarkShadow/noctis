#!/usr/bin/env python3
"""Vite dev server stub mock. VITE_MODE: vuln | vuln_hosts (answers only Host: localhost) | patched | echo (reflects the raw path)."""
import os
import json
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VITE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/@id/__vite-browser-external:"
        if MODE == "echo":
            return self._send(200, "Module \"%s\" has been externalized for browser compatibility" % self.path)
        if MODE == "vuln_hosts" and self.headers.get("Host") != "localhost":
            return self._send(403, "Blocked request. This host is not allowed.", "text/plain")
        if not self.path.startswith(prefix):
            return self._send(404, "Not found", "text/plain")
        ident = unquote(self.path[len(prefix):])
        if MODE.startswith("vuln"):
            code = ('throw new Error(`Module "%s" has been externalized for browser compatibility.`)' % ident)
        else:
            code = ('const path = %s\nthrow new Error(`Module "${path}" has been externalized for browser '
                    'compatibility.`)' % json.dumps(ident))
        self._send(200, "export default new Proxy({}, { get(_, key) { %s } })" % code, "text/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
