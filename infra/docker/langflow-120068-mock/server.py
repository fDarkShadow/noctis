#!/usr/bin/env python3
# Mock of Langflow /api/v1/version. LANGFLOW_MODE=vuln (1.13.0), patched (1.13.1) or other (another product).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LANGFLOW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        version = "1.13.1" if MODE == "patched" else "1.13.0"
        package = "OtherApp" if MODE == "other" else "Langflow"
        code, body = 404, b"{}"
        if self.path == "/api/v1/version":
            code, body = 200, ('{"version":"%s","main_version":"%s","package":"%s"}' % (version, version, package)).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
