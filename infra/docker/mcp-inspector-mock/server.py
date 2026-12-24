#!/usr/bin/env python3
"""MCP Inspector proxy: vuln = no auth (<0.14.1); patched = 401; other = not the product."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
import re
from urllib.parse import parse_qs, urlsplit

MODE = os.environ.get("MCP_INSPECTOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health":
            return self._send(200, '{"status":"ok"}')
        if MODE == "other":
            # Catch-all that echoes the request: must never be reported.
            return self._send(200, '{"defaultEnvironment":{},"defaultArgs":"","echo":"%s"}' % self.path.replace('"', ""), "text/plain")
        if MODE != "vuln":
            return self._send(401, '{"error":"Unauthorized"}')
        if url.path == "/config":
            return self._send(200, '{"defaultEnvironment":{"PATH":"/usr/bin"},"defaultCommand":"","defaultArgs":""}')
        if url.path == "/stdio":
            q = parse_qs(url.query)
            # Only the arithmetic of the probe is evaluated; no process is started.
            m = re.search(r"'NOCTIS'\+\((\d+)\*(\d+)\)", q.get("args", [""])[0])
            if q.get("command") == ["node"] and m:
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
                return self._send(200, 'event: endpoint\ndata: /message?sessionId=1\n\nevent: message\ndata: {"jsonrpc":"2.0","method":"notifications/stderr","params":{"content":"%s"}}\n\n' % out, "text/event-stream")
        return self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
