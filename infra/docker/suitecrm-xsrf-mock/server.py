#!/usr/bin/env python3
"""SuiteCRM Referer reflection (CVE-2025-54783). Modes: vuln, patched, other (another CRM)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("SUITECRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/index.php":
            self._send(404, "Not found")
            return
        action = parse_qs(url.query).get("action", [""])[0]
        if action == "Login":
            brand = "Powered by SugarCRM" if MODE == "other" else "Supercharged by SuiteCRM"
            self._send(200, f"<html><title>CRM</title><a>&copy; {brand}</a></html>")
            return
        ref = self.headers.get("Referer", "")
        host = ref.split("://", 1)[-1].split("/")[0]
        if action != "LoggedOut" or not host:
            self._send(200, "<html></html>")
            return
        if MODE == "patched":
            host = escape(host)
        self._send(200, "<h3 style='color:red'>Possible Cross Site Request Forgery (XSRF) Attack Detected</h3>\n"
                        f"<h3>{host}</h3>\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
