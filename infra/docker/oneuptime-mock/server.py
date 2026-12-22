#!/usr/bin/env python3
"""OneUptime /workflow/docs/ mock (CVE-2026-30958)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ONEUPTIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        doc = "This trigger lets you start the workflow with the incoming HTTP request.\n"
        prefix = "/workflow/docs/"
        if MODE == "other" or not self.path.startswith(prefix):
            return self._send(404, "Not Found")
        name = unquote(self.path[len(prefix):])
        if MODE != "vuln":
            name = name.rsplit("/", 1)[-1]
        # A proxy that rejects every encoded slash in front of a fixed release must not look vulnerable.
        if MODE == "slashblock" and "%2F" in self.path:
            return self._send(404, "Not Found")
        if ".." in name.split("/"):
            return self._send(403, "Forbidden")
        if name == "Webhook.md":
            return self._send(200, doc, "text/markdown")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
