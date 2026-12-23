#!/usr/bin/env python3
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("ACYM118495_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/wp-content/plugins/acymailing/readme.txt":
            if VARIANT == "other":
                return self._send(404, "Not found")
            version = "11.1.1" if MODE == "vuln" else "11.1.2"
            return self._send(200, "=== AcyMailing SMTP Newsletter ===\nContributors: acyba\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/" and q.get("page") == ["acymailing_front"] and q.get("task") == ["subscribe"]:
            target = unquote(q.get("redirect", ["/"])[0])
            if MODE == "vuln":
                target = target.replace("{user:key}", "Ab3dEf6hIj9kLm")
            else:
                target = target.replace("{user:key}", "user:key")
            if VARIANT == "slow":
                time.sleep(5)
            return self._send(302, "", headers={"Location": target})
        self._send(200, "<html><title>Just another WordPress site</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
