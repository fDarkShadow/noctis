#!/usr/bin/env python3
"""Mock of WordPress with LinkedIn Lite for CVE-2025-23937.
MOCK_MODE: vuln, version (flaw not reachable, only the affected version shows), patched (newer release, input refused),
catchall (answers the success marker to every request), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
SCRIPT = "/wp-content/plugins/linkedin-lite/linkedin_receiver.php"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(self.rfile.read(length).decode("utf-8", "replace"))

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        post = parse_qs(form)
        if url.path == "/wp-content/plugins/linkedin-lite/readme.txt" and MODE not in ("other", "catchall"):
            version = "1.2" if MODE == "patched" else "1.1"
            self._send(200, "=== LinkedIn Lite ===\nStable tag: %s\n" % version, "text/plain")
            return
        if url.path == SCRIPT and MODE != "other":
            state = unquote(query.get("state", [""])[0]).split("--SULI--")
            path = state[1] if len(state) > 1 else ""
            if MODE == "catchall" or (MODE == "vuln" and path == "../../../"):
                self._send(302, "", headers=[("Location", "&action=authFailUnknown")])
            else:
                self._send(200, "<br /><br /><p>Sorry, something went wrong :(<br /><a href=\"/\">Home</a></p>")
            return
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
