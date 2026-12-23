#!/usr/bin/env python3
"""Yu AI Code Mother static resource interface. YUAI_MODE=vuln resolves "..", patched rejects it with 400.
YUAI_MODE=catchall answers 500 octet-stream to every path (must stay clean)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("YUAI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(500)
        prefix = "/api/static/"
        if not self.path.startswith(prefix):
            return self._send(404, b"Not found", "text/plain")
        rest = self.path[len(prefix):]
        if ".." in rest.split("/"):
            if MODE != "vuln":
                return self._send(400, b"Bad request", "text/plain")
            if rest == "../code_output":
                return self._send(500)
        self._send(404)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
