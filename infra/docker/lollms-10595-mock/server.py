#!/usr/bin/env python3
"""LoLLMs SPA catch-all route (CVE-2026-10595). MOCK_VARIANT: other = not LoLLMs; catchall = answers any traversal with a passwd file."""
import json
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOLLMS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if path == "/api/welcome-info":
            if VARIANT == "other":
                self._send(404, "Not found")
            else:
                self._send(200, json.dumps({"welcome_text": "lollms", "welcome_slogan": "One tool to rule them all",
                                            "fun_fact_category": "General"}), "application/json")
            return
        if "/.." in path:
            if VARIANT in ("catchall", "other") or (VULN and path.endswith("/etc/passwd")):
                self._send(200, PASSWD, "text/plain")
            elif VULN:
                self._send(200, "<html><head><title>LoLLMs</title></head></html>")
            else:
                self._send(404, '{"detail":"Asset not found"}', "application/json")
            return
        self._send(200, "<html><head><title>LoLLMs</title></head></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
