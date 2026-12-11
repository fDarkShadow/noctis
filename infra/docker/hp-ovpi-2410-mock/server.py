#!/usr/bin/env python3
"""Mock HP OpenView Performance Insight — /jsp/sendEmail.jsp reflects the
request path unescaped into its <body bgcolor=...> tag (CVE-2011-2410).

Modes (OVPI_MODE):
  vuln      — sendEmail.jsp echoes the raw text after '">' in the request path into <body bgcolor="
  patched   — sendEmail.jsp HTML-escapes the path
  reflector — every path is echoed the vulnerable way (catch-all honeypot);
              the non-sendEmail.jsp control must keep it clean
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OVPI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # self.path is the raw request target, exactly as sent
        path = self.path
        if path.startswith("/jsp/sendEmail.jsp") or MODE == "reflector":
            # the page prints what follows the first '">' of the request target
            tail = path.split('">', 1)[1] if '">' in path else ""
            shown = tail if MODE in ("vuln", "reflector") else html.escape(tail)
            self._send(200, "<html><head><title>Send Email</title></head>"
                       '<body bgcolor="%s">' % shown + "<form>Send</form></body></html>")
        else:
            self._send(404, "<html><body><h1>HTTP Status 404</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
