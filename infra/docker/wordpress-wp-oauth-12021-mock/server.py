#!/usr/bin/env python3
import html
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | subdir: a configured provider (github), message printed raw
# noconf: vulnerable version, no provider configured | patched | escaped | other | catchall
MODE = os.environ.get("M12021_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/wp-oauth/readme.txt"
VERSION = "0.4.2" if MODE == "patched" else "0.4.1"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== WP-OAuth ==="
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if url.path == README:
            return self._send(200, TITLE + "\nContributors: x\nStable tag: " + VERSION + "\n\nText.\n", "text/plain")
        if url.path != BASE + "/":
            return self._send(404, "Not found")
        sid = self.headers.get("Cookie", "").partition("PHPSESSID=")[2].split(";")[0]
        if "connect" in query:
            sid = secrets.token_hex(13)
            if query["connect"][0] == "github" and MODE != "noconf":
                message = query.get("error_description", [""])[0]
                SESSIONS[sid] = html.escape(message) if MODE in ("patched", "escaped") else message
            else:
                SESSIONS[sid] = "This third-party authentication provider has not been enabled."
            return self._send(302, "", headers=(("Set-Cookie", "PHPSESSID=" + sid + "; path=/"),
                                              ("Set-Cookie", "lb=node1; path=/"), ("Location", BASE + "/")))
        message = SESSIONS.pop(sid, "")
        self._send(200, "<html><body>Home<div id='wpoa-result'>" + message + "</div></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
