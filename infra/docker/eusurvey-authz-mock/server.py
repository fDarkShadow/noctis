#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EUSURVEY_MODE", "patched")
# Footer text after "Version", as written at build time.
FOOTER = os.environ.get("EUSURVEY_FOOTER") or (
    "v1.6  (23/04/2026 17:23)" if MODE == "vuln" else "v1.7  (30/09/2026 09:12)")
# Contribution PDF route: "open" (vulnerable), "removed" or "blocked".
ROUTE = os.environ.get("EUSURVEY_ROUTE") or ("open" if MODE == "vuln" else "removed")
CONTEXT = os.environ.get("EUSURVEY_CONTEXT", "/eusurvey")

LOGIN = """<!DOCTYPE html><html><head><title>{title} - Login</title></head><body>
<form action="{ctx}/login" method="post"></form>
<div id="footerVersionNumber">

					Version

					&nbsp{footer}
</div></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            if self.path.endswith("/auth/login"):
                self._send(200, LOGIN.format(title="Acme Forms", ctx=CONTEXT, footer=FOOTER))
            else:
                self._send(404, "Not found")
            return
        if not self.path.startswith(CONTEXT + "/"):
            self._send(404, "Not found")
            return
        path = self.path[len(CONTEXT):]
        if path == "/auth/login":
            self._send(200, LOGIN.format(title="EUSurvey", ctx=CONTEXT, footer=FOOTER))
        elif path.startswith("/preparepublishedcontribution/") and ROUTE == "open":
            self._send(302, location=CONTEXT + "/errors/500.html?contextpath=%2Feusurvey")
        elif path.startswith("/preparepublishedcontribution/") and ROUTE == "blocked":
            self._send(403, "Forbidden")
        else:
            self._send(302, location=CONTEXT + "/auth/login")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
