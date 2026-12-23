#!/usr/bin/env python3
"""Nuclio dashboard namespace handling: 1.17.3 hands it to a shell (emulated, nothing is executed), 1.17.4 rejects it."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NUCLIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '{"echo": "%s"}' % self.headers.get("X-Nuclio-Project-Namespace", ""))
        if self.path == "/api/versions":
            label = "1.17.3" if MODE == "vuln" else "1.17.4"
            return self._send(200, '{"dashboard":{"arch":"amd64","gitCommit":"2eacab52","label":"%s","os":"linux"}}' % label)
        if self.path != "/api/projects":
            return self._send(404, "{}")
        ns = self.headers.get("X-Nuclio-Project-Namespace", "")
        if not ns:
            return self._send(200, "{}")
        if MODE != "vuln":
            return self._send(400, '{"error":"Namespace doesn\'t conform to k8s naming convention."}')
        m = re.search(r'\.\./dev/null";printf .*noctis-%s.* \$\(\((\d+)\*(\d+)\)\)\|base64 -w0;true "$', ns)
        if not m:
            return self._send(500, '{"error":"exit status 2"}')
        name = "noctis-%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, '{"%s":{"metadata":{"name":"%s"},"spec":{},"status":{}}}' % (name, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
