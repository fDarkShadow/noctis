#!/usr/bin/env python3
"""Mock Atlassian Confluence — CVE-2015-8398 REST API reflected XSS.

The prototype REST endpoint /rest/prototype/1/session/check/{username}
answers an anonymous caller with an "Expected user <username> ..." message.

VULN_MODE (Confluence 5.8.15): the decoded {username} is reflected verbatim,
so an HTML tag sent in the path comes back with its angle brackets intact.

Patched (5.8.17+): the username is HTML-encoded before it is reflected, so
the same probe returns `&lt;tag&gt;` and the feed must not report it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("CONFLUENCE_MODE", "patched") == "vuln"

CHECK_PREFIX = "/rest/prototype/1/session/check/"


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
        path = urlsplit(self.path).path
        if path.startswith(CHECK_PREFIX):
            user = unquote(path[len(CHECK_PREFIX):])
            shown = user if VULN_MODE else html.escape(user)
            self._send(
                200,
                f"Expected user {shown} but no user is logged in",
                "text/html;charset=UTF-8",
            )
        elif path in ("/", "/login.action"):
            self._send(
                200,
                "<html><head><title>Log In - Confluence</title></head>"
                '<body><span id="footer-build-information">5.8.15</span></body></html>',
                "text/html;charset=UTF-8",
            )
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
