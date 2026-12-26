#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# AnythingLLM export download route (CVE-2024-3279). Replies copied from the server run from source.
MODE = os.environ.get("ANYTHINGLLM_MODE", "patched")
NOT_FOUND = '<!DOCTYPE html>\n<html lang="en"><body><pre>Cannot GET %s</pre></body></html>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers: self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/api/system/data-exports/"
        if MODE == "vuln" and self.path.startswith(prefix):
            name = self.path[len(prefix):]
            self._send(404, '{"error":404,"msg":"File %s does not exist in exports."}' % name, "application/json")
        elif MODE == "protected" and self.path.startswith(prefix):
            self._send(401, '{"error":"No auth token found."}', "application/json")
        elif MODE == "catchall":
            self._send(404, '{"error":404,"msg":"Not found"}', "application/json")
        else:
            self._send(404, NOT_FOUND % self.path, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
